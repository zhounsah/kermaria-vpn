import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  configurationHaOperations,
  fetchConfigurationHa,
  fetchHaMigrationReview,
  migrationReviewMatches,
  runConfigurationHaOperation,
  type ConfigurationHaOperation,
  type ConfigurationHaResult,
  type ConfigurationHaStatus,
  type HaMigrationReview,
} from "./configurationHaApi";
import { useLanguage } from "./i18n";
import { coordinationConflict, fetchCoordination, type Coordination } from "./coordinationApi";
import CoordinationSection from "./CoordinationSection";

type Props = {
  token: string;
  disabled: boolean;
  onBusyChange: (busy: boolean) => void;
  onConfigurationChanged: () => Promise<void>;
};

function errorCode(error: unknown): string {
  return error instanceof Error ? error.message : "request_failed";
}

export default function ConfigurationHaPanel({ token, disabled, onBusyChange, onConfigurationChanged }: Props) {
  const { t, language } = useLanguage();
  const [status, setStatus] = useState<ConfigurationHaStatus | null>(null);
  const [coordination, setCoordination] = useState<{ token: string; value: Coordination | null; error: string; loading: boolean }>({ token, value: null, error: "", loading: true });
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [statusError, setStatusError] = useState("");
  const [error, setError] = useState("");
  const [operation, setOperation] = useState<ConfigurationHaOperation | "">("");
  const [reason, setReason] = useState("");
  const [review, setReview] = useState<HaMigrationReview | null>(null);
  const [result, setResult] = useState<ConfigurationHaResult | null>(null);
  const request = useRef<AbortController | null>(null);
  const operationInFlight = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    request.current = controller;
    setStatus(null);
    setStatusError("");
    setLoading(true);
    void refreshCoordination(controller.signal);
    fetchConfigurationHa(token, controller.signal).then(value => {
      if (!controller.signal.aborted) setStatus(value);
    }).catch(failure => {
      if (!controller.signal.aborted) setStatusError(errorCode(failure));
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => {
      request.current?.abort();
      if (operationInFlight.current) {
        operationInFlight.current = false;
        onBusyChange(false);
      }
    };
  }, [token, onBusyChange]);

  function beginRequest(): AbortSignal {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    operationInFlight.current = true;
    setBusy(true);
    onBusyChange(true);
    return controller.signal;
  }

  async function refreshCoordination(signal: AbortSignal) {
    if (signal.aborted) return;
    setCoordination({ token, value: null, error: "", loading: true });
    try {
      const value = await fetchCoordination(token, signal);
      if (!signal.aborted) setCoordination({ token, value, error: "", loading: false });
    } catch (failure) {
      if (!signal.aborted) setCoordination({ token, value: null, error: errorCode(failure), loading: false });
    }
  }

  function endRequest(signal: AbortSignal) {
    if (signal.aborted) return;
    operationInFlight.current = false;
    setBusy(false);
    onBusyChange(false);
  }

  async function refreshStatus(signal: AbortSignal) {
    try {
      const next = await fetchConfigurationHa(token, signal);
      if (signal.aborted) return null;
      setStatus(next);
      setStatusError("");
      return next;
    } catch (failure) {
      if (signal.aborted) return null;
      setStatus(null);
      setStatusError(errorCode(failure));
      return null;
    }
  }

  async function reload() {
    const signal = beginRequest();
    setOperation("");
    setReason("");
    setReview(null);
    setError("");
    void refreshCoordination(signal);
    try { await refreshStatus(signal); }
    finally { endRequest(signal); }
  }

  async function reviewMigration() {
    if (!status || disabled || busy) return;
    const signal = beginRequest();
    void refreshCoordination(signal);
    setError("");
    setReview(null);
    try {
      const prepared = await fetchHaMigrationReview(token, signal);
      if (!migrationReviewMatches(status, prepared)) throw new Error("migration_scope_changed");
      if (!signal.aborted) setReview(prepared);
    } catch (failure) {
      if (!signal.aborted) setError(errorCode(failure));
    } finally { endRequest(signal); }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!status || !operation || !canSubmit) return;
    const signal = beginRequest();
    setCoordination({ token, value: null, error: "", loading: true });
    setError("");
    setResult(null);
    let accepted: ConfigurationHaResult | undefined;
    try {
      accepted = await runConfigurationHaOperation(token, operation, status, reason.trim(), review ?? undefined, signal);
      if (signal.aborted) return;
      setResult(accepted);
      setOperation("");
      setReason("");
      setReview(null);
    } catch (failure) {
      if (!signal.aborted) setError(errorCode(failure));
    } finally {
      if (!signal.aborted) void refreshCoordination(signal);
      const latest = signal.aborted ? null : await refreshStatus(signal);
      if (!signal.aborted && (operation === "local-accounts-migration" || operation === "catch-up") &&
          (accepted || latest && latest.localRevision !== null && latest.localRevision !== status.localRevision)) {
        try { await onConfigurationChanged(); }
        catch { if (!signal.aborted && accepted) setError("configuration_refresh_failed"); }
      }
      endRequest(signal);
    }
  }

  const actions = status ? configurationHaOperations(status) : [];
  const coordinationCurrent = coordination.token === token ? coordination : { value: null, error: "", loading: true };
  const mismatch = coordinationCurrent.value ? coordinationConflict(coordinationCurrent.value, status) : "";
  const selected = operation && actions.includes(operation) ? operation : "";
  const matchingReview = status && review && migrationReviewMatches(status, review) ? review : null;
  const canSubmit = Boolean(selected && reason.trim() && !disabled && !busy &&
    (selected !== "local-accounts-migration" || matchingReview));
  const names: Record<ConfigurationHaOperation, string> = {
    initialize: t("Initialiser le journal", "Initialize the journal"),
    acquire: t("Acquérir le permis", "Acquire the permit"),
    release: t("Céder le permis au pair", "Release the permit to the peer"),
    "finish-release": t("Terminer la cession", "Finish the release"),
    "catch-up": t("Rattraper l’historique", "Catch up the history"),
    "confirm-replica": t("Confirmer le réplica", "Confirm the replica"),
    "local-accounts-migration": t("Migrer les comptes autonomes", "Migrate standalone accounts"),
  };
  const phases = [t("Initial", "Initial"), t("Titulaire enregistré", "Recorded holder"),
    t("Cession en cours", "Release in progress"), t("Cession enregistrée", "Release recorded")];
  const errors: Record<string, string> = {
    http_401: t("La session administrateur a expiré.", "The administrator session has expired."),
    http_403: t("L’accès administrateur est refusé.", "Administrator access was refused."),
    configuration_authority_busy: t("Une opération est en cours. Actualisez l’état.", "An operation is in progress. Refresh the status."),
    configuration_authority_unverifiable: t("L’autorité de configuration est invérifiable.", "Configuration authority cannot be verified."),
    configuration_peer_listener_unavailable: t("L’écoute du canal de preuve est arrêtée.", "The evidence listener is stopped."),
    configuration_authority_transition_refused: t("Le serveur a refusé la transition. Vérifiez le rôle et la preuve du pair.", "The server refused the transition. Check the role and peer evidence."),
    configuration_catch_up_refused: t("Le serveur a refusé le rattrapage.", "The server refused catch-up."),
    local_accounts_migration_unavailable: t("La revue de migration est indisponible pour ce nœud.", "The migration review is unavailable on this node."),
    local_accounts_migration_refused: t("Le serveur a refusé la migration ou son archivage. Relisez la revue pour reprendre.", "The server refused the migration or archive step. Reload the review to resume."),
    migration_scope_changed: t("Le rôle a changé. Actualisez l’état et relisez la revue.", "The role changed. Refresh the status and reload the review."),
    configuration_refresh_failed: t("L’opération est confirmée. Rechargez la configuration avant de l’éditer.", "The operation is confirmed. Reload the configuration before editing it."),
  };
  const periodicLabels = {
    skipped: t("Différée", "Deferred"), "not-applicable": t("Hors périmètre", "Not applicable"),
    applied: t("Révision appliquée", "Revision applied"), current: t("Révision confirmée", "Revision confirmed"),
    refused: t("Vérification refusée", "Verification refused"),
  };

  function describeResult(accepted: ConfigurationHaResult): string {
    if (accepted.operation === "catch-up")
      return accepted.applied ? t(`Révision ${accepted.revision} appliquée.`, `Revision ${accepted.revision} applied.`)
        : t(`Révision ${accepted.revision} déjà présente.`, `Revision ${accepted.revision} already present.`);
    if (accepted.operation === "confirm-replica")
      return t(`Révision ${accepted.revision} confirmée par le pair.`, `Revision ${accepted.revision} confirmed by the peer.`);
    if (accepted.operation === "local-accounts-migration")
      return accepted.alreadyCommitted
        ? t(`Archivage confirmé pour la révision ${accepted.configurationRevision}.`, `Archive confirmed for revision ${accepted.configurationRevision}.`)
        : t(`Migration publiée à la révision ${accepted.configurationRevision}.`, `Migration published at revision ${accepted.configurationRevision}.`);
    return t("Transition confirmée par le serveur.", "Transition confirmed by the server.");
  }

  return <section className="panel configuration-ha-panel" aria-label={t("Autorité de configuration", "Configuration authority")}>
    <div className="panel-heading">
      <h2>{t("Autorité de configuration", "Configuration authority")}</h2>
      <button type="button" className="secondary" disabled={loading || busy} onClick={() => void reload()}>
        {t("Actualiser l’état", "Refresh status")}
      </button>
    </div>
    {loading ? <p role="status">{t("Lecture de l’état…", "Reading status…")}</p> : null}
    {statusError ? <p className="panel-note" role="alert">{errors[statusError] ?? t("État HA indisponible.", "HA status unavailable.")}</p> : null}
    {result ? <p className="panel-note" role="status">{describeResult(result)} <code>{result.operationId}</code></p> : null}
    {error ? <p className="panel-note" role="alert">{errors[error] ?? t("Accusé indisponible. Vérifiez l’état avant de relancer.", "The acknowledgement is unavailable. Verify the status before retrying.")}</p> : null}
    <CoordinationSection value={mismatch ? null : coordinationCurrent.value} error={mismatch || coordinationCurrent.error}
      loading={coordinationCurrent.loading} hasListener={Boolean(status)} hasAuthorityScope={Boolean(status?.state)}/>
    {status ? <>
      <dl className="commercial-facts">
        <div><dt>{t("Journal", "Journal")}</dt><dd>{status.state ? phases[status.state.phase - 1] : t("À initialiser", "Awaiting initialization")}</dd></div>
        <div><dt>{t("Écoute locale du canal de preuve", "Local evidence listener")}</dt><dd>{status.peerListenerRunning ? t("Active", "Running") : t("Arrêtée", "Stopped")}</dd></div>
        <div><dt>{t("Permis d’écriture local", "Local write permit")}</dt><dd>{status.localPermit ? t("Actif", "Active") : t("Absent", "Absent")}</dd></div>
        <div><dt>{t("Révision locale", "Local revision")}</dt><dd>{status.localRevision ?? t("Indisponible", "Unavailable")}</dd></div>
        {status.state ? <>
          <div><dt>{t("Cluster et génération", "Cluster and generation")}</dt><dd>{status.state.clusterId} · {status.state.generation}</dd></div>
          <div><dt>{t("Nœud local", "Local node")}</dt><dd>{status.state.localNode}</dd></div>
          <div><dt>{t("Pair", "Peer")}</dt><dd>{status.state.peerNode}</dd></div>
          <div><dt>{t("Titulaire désigné et époque", "Designated holder and epoch")}</dt><dd>{status.state.holder} · {status.state.epoch}</dd></div>
        </> : null}
        <div><dt>{t("Rattrapage périodique", "Periodic catch-up")}</dt><dd>{status.replicationIntervalMs === null
          ? t("Désactivé", "Disabled") : `${status.replicationIntervalMs.toLocaleString(language)} ms`}</dd></div>
        <div><dt>{t("Transfert des écritures", "Mutation forwarding")}</dt><dd>{status.forwardPeerMutations ? t("Activé", "Enabled") : t("Désactivé", "Disabled")}</dd></div>
        <div><dt>{t("Réplication des comptes locaux", "Local account replication")}</dt><dd>{status.replicateLocalHubAccounts ? t("Activée", "Enabled") : t("Désactivée", "Disabled")}</dd></div>
        {status.periodicReplication ? <div><dt>{t("Dernier cycle périodique", "Last periodic check")}</dt><dd>
          {periodicLabels[status.periodicReplication.status]}
          {status.periodicReplication.revision === null ? null : ` · ${t("révision", "revision")} ${status.periodicReplication.revision}`}
          {status.periodicReplication.confirmedAt ? ` · ${new Date(status.periodicReplication.confirmedAt).toLocaleString(language)}` : null}
        </dd></div> : null}
      </dl>
      {actions.length > 0 ? <form onSubmit={e => void submit(e)}>
        <fieldset disabled={disabled || busy}>
          <label>{t("Opération", "Operation")} <select value={selected} onChange={e => {
            const selected = actions.find(action => action === e.target.value) ?? "";
            setOperation(selected);
            setReason("");
            setReview(null);
            setResult(null);
            setError("");
          }}><option value="">{t("Choisir", "Choose")}</option>{actions.map(action => <option key={action} value={action}>{names[action]}</option>)}</select></label>
          {selected === "finish-release" && status.state ? <p>{t("Cession en cours", "Pending release")} <code>{status.state.transfer}</code></p> : null}
          {selected === "local-accounts-migration" ? <>
            <button type="button" className="secondary" onClick={() => void reviewMigration()}>{t("Lire la revue de migration", "Load migration review")}</button>
            {matchingReview ? <dl className="commercial-facts ha-review">
              <div><dt>{t("Historique revu", "Reviewed history")} · {matchingReview.plan.configurationRevision}</dt><dd><code className="ha-digest">{matchingReview.plan.configurationSha256}</code></dd></div>
              <div><dt>{t("Comptes revus", "Reviewed accounts")} · {matchingReview.plan.accountRevision}</dt><dd><code className="ha-digest">{matchingReview.plan.accountSha256}</code></dd></div>
            </dl> : review ? <p role="alert">{errors.migration_scope_changed}</p> : null}
            <p>{t("Les accès locaux reprennent après le rattrapage du pair et la réacquisition du permis.", "Local access resumes after the peer catches up and the permit is reacquired.")}</p>
          </> : null}
          {selected ? <>
            <label>{t("Motif", "Reason")} <input required maxLength={1024} value={reason} onChange={e => setReason(e.target.value)}/></label>
            <button type="submit" className="primary" disabled={!canSubmit}>{names[selected]}</button>
          </> : null}
        </fieldset>
      </form> : null}
    </> : null}
  </section>;
}
