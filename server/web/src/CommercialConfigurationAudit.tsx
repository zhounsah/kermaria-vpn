import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";

type Entry = { actor: string; reason: string; at: string; revision: string };
type Journal = { state: "loading" | "error" } | { state: "ready"; entries: Entry[] };

function isEntry(value: unknown): value is Entry {
  if (!value || typeof value !== "object") return false;
  const entry = value as Partial<Entry>;
  return typeof entry.actor === "string" && entry.actor.length <= 256 &&
    typeof entry.reason === "string" && entry.reason.length <= 1024 &&
    typeof entry.at === "string" && Number.isFinite(Date.parse(entry.at)) &&
    typeof entry.revision === "string" && /^[1-9][0-9]*$/.test(entry.revision);
}

export default function CommercialConfigurationAudit({ token }: { token: string }) {
  const { t, language } = useLanguage();
  const [attempt, setAttempt] = useState(0);
  const [journal, setJournal] = useState<Journal>({ state: "loading" });
  useEffect(() => {
    const controller = new AbortController();
    setJournal({ state: "loading" });
    void fetch("/api/v1/administration/configuration-audit", {
      cache: "no-store", credentials: "same-origin", signal: controller.signal,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    }).then(async response => {
      if (!response.ok) throw new Error("Audit unavailable");
      const payload = await response.json();
      if (payload?.source !== "configuration_history" || !Array.isArray(payload.entries) ||
          payload.entries.length > 100 || !payload.entries.every(isEntry)) throw new Error("Invalid audit");
      if (!controller.signal.aborted) setJournal({ state: "ready", entries: payload.entries });
    }).catch(() => {
      if (!controller.signal.aborted) setJournal({ state: "error" });
    });
    return () => controller.abort();
  }, [attempt, token]);

  const dateFormat = new Intl.DateTimeFormat(language === "fr" ? "fr-FR" : "en-GB", { dateStyle: "short", timeStyle: "short" });
  return <section className="panel" aria-labelledby="configuration-audit-title">
    <div className="panel-heading"><h2 id="configuration-audit-title">{t("Modifications de la configuration serveur", "Server configuration changes")}</h2>
      <button type="button" className="secondary" disabled={journal.state === "loading"} onClick={() => setAttempt(value => value + 1)}>{t("Actualiser", "Refresh")}</button>
    </div>
    <p className="panel-note">{t("100 dernières révisions de la configuration serveur. Les comptes autonomes et les événements du moteur disposent de journaux distincts.",
      "Last 100 server configuration revisions. Standalone accounts and engine events have separate logs.")}</p>
    {journal.state === "loading" && <p className="panel-note" role="status">{t("Lecture des modifications…", "Reading changes…")}</p>}
    {journal.state === "error" && <p className="panel-note" role="alert">{t("Journal indisponible. Actualisez pour réessayer.", "The log is unavailable. Refresh to try again.")}</p>}
    {journal.state === "ready" && (journal.entries.length === 0
      ? <p className="panel-note">{t("Aucune modification enregistrée.", "No changes recorded.")}</p>
      : <div className="table-wrap"><table><thead><tr><th>{t("Date", "Date")}</th><th>{t("Administrateur", "Administrator")}</th><th>{t("Modification", "Change")}</th><th>{t("Révision enregistrée", "Saved revision")}</th></tr></thead>
        <tbody>{journal.entries.map(entry => <tr key={entry.revision}><td><time dateTime={entry.at}>{dateFormat.format(new Date(entry.at))}</time></td><td>{entry.actor}</td><td>{entry.reason}</td><td>{entry.revision}</td></tr>)}</tbody></table></div>)}
  </section>;
}
