import type { Coordination } from "./coordinationApi";
import { useLanguage } from "./i18n";

export default function CoordinationSection({ value, error, loading, hasListener, hasAuthorityScope }: {
  value: Coordination | null; error: string; loading: boolean; hasListener: boolean; hasAuthorityScope: boolean;
}) {
  const { t, language } = useLanguage();
  const reasons: Record<string, string> = {
    "role-not-configured": t("Rôle non configuré", "Role not configured"), "local-role-unverifiable": t("Rôle local invérifiable", "Local role unverifiable"),
    "local-proof-listener-unavailable": t("Écoute de preuve locale indisponible", "Local evidence listener unavailable"),
    uninitialized: t("Journal non initialisé", "Journal not initialized"), "pending-fencing": t("Isolation en cours", "Fencing pending"),
    follower: t("Nœud suiveur", "Follower node"), "preferred-peer-in-ambiguity": t("Pair préféré en situation ambiguë", "Preferred peer in an ambiguous state"),
    "peer-proof-refused-or-elapsed": t("Preuve du pair refusée ou expirée", "Peer evidence refused or elapsed"),
    "role-not-held": t("Rôle non détenu", "Role not held"), "live-local-permit": t("Permis local effectif", "Live local permit"),
    "automatic-resume-disabled": t("Reprise automatique désactivée", "Automatic resume disabled"),
    "first-authenticated-heartbeat-exclusion-proof-still-required": t("Premier signal authentifié, preuve d’exclusion requise", "First authenticated heartbeat, exclusion proof required"),
    "fresh-peer-reachable-exclusion-proof-still-required": t("Pair joignable, preuve d’exclusion requise", "Peer reachable, exclusion proof required"),
  };
  const heartbeats: Record<string, string> = { waiting: t("En attente", "Waiting"), stale: t("Périmé", "Stale"), indeterminate: t("Indéterminé", "Indeterminate"), suspected: t("Perte suspectée", "Loss suspected"), reachable: t("Joignable", "Reachable"), recovering: t("En rétablissement", "Recovering") };
  const outcomes: Record<string, string> = { reauthorized: t("Réautorisé", "Reauthorized"), refused: t("Refusé", "Refused"), cancelled: t("Annulé", "Cancelled"), "deferred-stale-observation": t("Différé : observation périmée", "Deferred: stale observation"), "audit-unavailable": t("Audit indisponible", "Audit unavailable") };
  const audit: Record<string, string> = { waiting: t("En attente", "Waiting"), recorded: t("Enregistré", "Recorded"), unavailable: t("Indisponible", "Unavailable") };
  const supervisionStatuses: Record<string, string> = { waiting: t("En attente", "Waiting"), ok: "OK", problem: t("Problème", "Problem"), unavailable: t("Indisponible", "Unavailable"), stale: t("Périmé", "Stale") };
  const assessments: Record<string, string> = {
    waiting: t("En attente de supervision", "Waiting for monitoring"),
    "monitoring-unavailable": t("Supervision indisponible ou périmée", "Monitoring unavailable or stale"),
    "alert-with-fresh-heartbeat": t("Alerte avec signal authentifié récent", "Alert with fresh authenticated heartbeat"),
    "alert-without-fresh-heartbeat": t("Alerte sans signal authentifié récent", "Alert without fresh authenticated heartbeat"),
    "trigger-ok-with-fresh-heartbeat": t("Déclencheur OK avec signal authentifié récent", "Trigger OK with fresh authenticated heartbeat"),
    "trigger-ok-without-fresh-heartbeat": t("Déclencheur OK sans signal authentifié récent", "Trigger OK without fresh authenticated heartbeat"),
  };
  function outcome(code: string) {
    const suffix = "-audit-unavailable";
    return code.endsWith(suffix) ? `${outcomes[code.slice(0, -suffix.length)]} · ${t("audit indisponible", "audit unavailable")}` : outcomes[code];
  }
  const permit = (v: boolean | null) => v === null ? t("Invérifiable", "Unverified") : v ? t("Actif", "Active") : t("Absent", "Absent");
  const errors: Record<string, string> = {
    http_404: t("Coordination indisponible sur cette version du serveur.", "Coordination is unavailable on this server version."),
    http_405: t("Coordination indisponible sur cette version du serveur.", "Coordination is unavailable on this server version."),
    scope_mismatch: t("Les états concernent des périmètres différents. Actualisez l’état.", "The snapshots refer to different scopes. Refresh the status."),
    observation_mismatch: t("L’autorité de configuration a changé entre les lectures. Actualisez l’état.", "Configuration authority changed between reads. Refresh the status."),
  };
  return <section className="coordination-section" aria-label={t("Coordination HA", "HA coordination")}>
    <h3>{t("Coordination HA", "HA coordination")}</h3>
    {loading ? <p role="status">{t("Lecture de la coordination…", "Reading coordination…")}</p> : null}
    {error ? <p className="panel-note" role="alert">{errors[error] ?? t("Coordination indisponible ou réponse invalide.", "Coordination unavailable or invalid response.")}</p> : null}
    {value && !value.enabled ? <p>{t("Coordination manuelle (profil STRICT).", "Manual coordination (STRICT profile).")}</p> : null}
    {value?.enabled ? <>
      <p>{t("Le signal du pair mesure la réponse mTLS. Toute reprise exige une preuve d’exclusion distincte.", "The peer heartbeat measures the mTLS response. Resuming a role requires separate exclusion proof.")}</p>
      <dl className="commercial-facts">
        <div><dt>{t("Profil configuré", "Configured profile")}</dt><dd>{value.profile}</dd></div>
        {!hasAuthorityScope ? <div><dt>{t("Périmètre de coordination", "Coordination scope")}</dt><dd>{value.clusterId} · {t("génération", "generation")} {value.generation} · {value.localNode} / {value.peerNode}</dd></div> : null}
        {!hasListener ? <div><dt>{t("Écoute locale du canal de preuve", "Local evidence listener")}</dt><dd>{value.localProofListenerRunning ? t("Active", "Running") : t("Arrêtée", "Stopped")}</dd></div> : null}
        <div><dt>{t("Signal authentifié du pair", "Authenticated peer heartbeat")}</dt><dd>{heartbeats[value.peer.status]}{value.peer.observedAt ? ` · ${new Date(value.peer.observedAt).toLocaleString(language)} · ${t("âge à la lecture", "age at sampling")} ${value.peer.ageMs?.toLocaleString(language)} ms` : ` · ${t("aucune observation", "no observation")}`}</dd></div>
        {value.supervision ? <>
          <div><dt>{t("Supervision Zabbix (avis uniquement)", "Zabbix monitoring (advisory only)")}</dt><dd>{supervisionStatuses[value.supervision.status]}{value.supervision.observedAt ? ` · ${new Date(value.supervision.observedAt).toLocaleString(language)} · ${t("âge à la lecture", "age at sampling")} ${value.supervision.ageMs?.toLocaleString(language)} ms` : ` · ${t("aucune observation", "no observation")}`}</dd></div>
          <div><dt>{t("Évaluation indicative", "Advisory assessment")}</dt><dd>{assessments[value.supervision.assessment]}</dd></div>
        </> : null}
        <div><dt>{t("Nœud préféré configuré", "Configured preferred node")}</dt><dd>{value.preferredNode ?? t("Aucun", "None")}</dd></div>
        <div><dt>{t("Reprise automatique locale", "Automatic local resume")}</dt><dd>{value.autoResumeLocalAuthorities ? t("Activée", "Enabled") : t("Désactivée", "Disabled")}{value.acceptAvailabilityTradeoff ? ` · ${t("compromis de disponibilité accepté", "availability tradeoff accepted")}` : ""}</dd></div>
        {([ [t("Configuration", "Configuration"), value.configuration], [t("VIP d’entrée", "Ingress VIP"), value.ingressVip] ] as const).map(([name, role]) => <div key={name}><dt>{t("Permis local", "Local permit")} · {name}</dt><dd>{permit(role.localPermit)} · {reasons[role.decision.reason]}</dd></div>)}
        <div><dt>{t("Dernière reprise automatique", "Last automatic resume")}</dt><dd>{value.lastAutomaticResume ? `${value.lastAutomaticResume.role === 1 ? t("Configuration", "Configuration") : t("VIP d’entrée", "Ingress VIP")} · ${outcome(value.lastAutomaticResume.outcome)} · ${new Date(value.lastAutomaticResume.at).toLocaleString(language)} · ${t("époque", "epoch")} ${value.lastAutomaticResume.epoch}` : t("Aucune rapportée", "None reported")}</dd></div>
        <div><dt>{t("Audit de coordination", "Coordination audit")}</dt><dd>{audit[value.auditStatus]}</dd></div>
      </dl>
    </> : null}
  </section>;
}
