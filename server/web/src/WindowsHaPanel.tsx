import { useEffect, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { useLanguage } from "./i18n";

type Status = { state: string; role?: "primary" | "standby"; pairId?: string; serviceAddress?: string; observedAt?: string; reason?: string };
type Adapter = { id: string; name: string };

async function haRequest(path: string, token: string, init?: RequestInit) {
  const headers = new Headers(init?.headers);
  if (token) headers.set("Authorization", "Bearer " + token);
  const response = await fetch("/api/v1/ha" + path, { ...init, headers, cache: "no-store", credentials: "same-origin" });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    const code = body?.error;
    throw new Error(typeof code === "string" && /^[a-z_]{1,80}$/.test(code) ? code : "http_" + response.status);
  }
  return response.json();
}

export default function WindowsHaPanel({ token }: { token: string }) {
  const { t } = useLanguage();
  const [status, setStatus] = useState<Status>();
  const [adapters, setAdapters] = useState<Adapter[]>();
  const [setup, setSetup] = useState(false);
  const [role, setRole] = useState<"primary" | "standby">("primary");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const labels: Record<string, string> = {
    unconfigured: t("Haute disponibilité non configurée", "High availability is not configured"),
    primary: t("Nœud principal désigné", "Designated primary"),
    primary_locked: t("Redémarrage du VPN verrouillé sur le principal", "VPN restart locked on the primary"),
    standby: t("Secours en veille", "Standby waiting"),
    checking: t("Vérification du retrait du principal", "Verifying primary withdrawal"),
    active: t("Dernière reprise vérifiée sur le secours", "Last takeover verified on the standby"),
    activation_recorded: t("Reprise enregistrée, observation du moteur en attente", "Takeover recorded, awaiting engine observation"),
    manual_required: t("Reprise manuelle requise", "Manual recovery required"),
    unavailable: t("État indisponible", "Status unavailable"),
  };
  const conditions: Record<string, string> = {
    zabbix_unavailable: t("Le signal Zabbix ne peut pas être vérifié.", "The Zabbix signal cannot be verified."),
    primary_release_unproven: t("Le retrait du principal ne peut pas être confirmé.", "Primary withdrawal cannot be confirmed."),
    local_recovery_required: t("L’état du moteur local doit être vérifié.", "The local engine state requires review."),
    local_cleanup_unconfirmed: t("Vérifiez le service VPN et l’adresse locale avant de reprendre.", "Verify the VPN service and local address before proceeding."),
    invalid_ha_configuration: t("La configuration de haute disponibilité est invalide ou inaccessible.", "The HA configuration is invalid or unavailable."),
  };

  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function update() {
      try {
        const value = await haRequest("", token, { signal: controller.signal }) as Status;
        if (!controller.signal.aborted) setStatus(value);
      } catch { if (!controller.signal.aborted) setStatus({ state: "unavailable" }); }
      if (!controller.signal.aborted) timer = setTimeout(update, 5000);
    }
    void update();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [token]);

  async function openSetup() {
    setError("");
    try {
      const value = await haRequest("/interfaces", token) as Adapter[];
      setAdapters(value);
      setSetup(true);
    } catch (failure) { setError((failure as Error).message); }
  }

  async function submit(event: FormEvent<HTMLFormElement>, configure: boolean) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    const field = (name: string) => String(values.get(name) ?? "").trim();
    setError("");
    setBusy(true);
    try {
      const headers = new Headers(auditHeaders(field("reason")));
      if (configure) {
        headers.set("Content-Type", "application/json");
        await haRequest("/configuration", token, { method: "PUT", headers, body: JSON.stringify({
          settings: {
            role, pairId: field("pair"), serviceAddress: field("address"), prefixLength: Number(field("prefix")),
            interfaceId: field("interface"),
            peer: role === "standby" ? {
              proofUrl: field("proof"), certificateSha256: field("pin"), zabbixUrl: field("zabbix"), triggerId: field("trigger"),
            } : null,
          },
          peerToken: field("peerToken"), zabbixToken: role === "standby" ? field("zabbixToken") : null,
        }) });
        setSetup(false);
      } else {
        if (status?.role === "standby" && status.pairId) headers.set("X-Kermaria-Ha-Isolated-Pair", status.pairId);
        await haRequest(status?.role === "primary" ? "/release" : "/manual-promote", token, { method: "POST", headers });
      }
      form.reset();
      setConfirmed(false);
      setStatus(await haRequest("", token) as Status);
    } catch (failure) { setError((failure as Error).message); }
    finally { setBusy(false); }
  }

  const eligible = status?.role === "primary" || (status?.role === "standby" && status.state === "manual_required");
  return <section className="panel">
    <div className="panel-heading"><h2>{t("Bascule du moteur Windows", "Windows engine failover")}</h2>
      {status?.state === "unconfigured" && !setup && <button type="button" className="primary" onClick={() => void openSetup()}>{t("Configurer la paire", "Configure pair")}</button>}
    </div>
    <p role="status">{status ? (labels[status.state] ?? labels.unavailable) : t("Lecture de l’état…", "Reading status…")}</p>
    {status?.reason && <p>{conditions[status.reason] ?? status.reason}</p>}
    {status?.pairId && <dl className="commercial-facts"><div><dt>{t("Identifiant de paire", "Pair identifier")}</dt><dd>{status.pairId}</dd></div><div><dt>{t("Adresse de service", "Service address")}</dt><dd>{status.serviceAddress}</dd></div></dl>}
    {error && <p role="alert">{conditions[error] ?? error}</p>}
    {setup && status?.state === "unconfigured" && <form onSubmit={e => void submit(e, true)}>
      <fieldset disabled={busy}>
        <label>{t("Rôle du nœud", "Node role")} <select value={role} onChange={e => setRole(e.target.value as typeof role)}><option value="primary">{t("Principal", "Primary")}</option><option value="standby">{t("Secours", "Standby")}</option></select></label>
        <label>{t("Identifiant de paire commun (UUID)", "Shared pair identifier (UUID)")} <input name="pair" required maxLength={36}/></label>
        <label>{t("Adresse IPv4 de service réservée", "Reserved service IPv4 address")} <input name="address" required maxLength={15}/></label>
        <label>{t("Longueur du préfixe", "Prefix length")} <input name="prefix" type="number" min={1} max={32} required/></label>
        <label>{t("Interface de service en IPv4 statique", "Service interface with static IPv4")} <select name="interface" required><option value="">{t("Sélectionner", "Select")}</option>{adapters?.map(a => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label>
        <label>{t("Jeton d’arbitrage commun", "Shared peer token")} <input name="peerToken" type="password" autoComplete="off" minLength={32} maxLength={256} required/></label>
        {role === "standby" && <>
          <label>{t("URL HTTPS de preuve du principal", "Primary HTTPS proof URL")} <input name="proof" type="url" required/></label>
          <label>{t("SHA‑256 du certificat du principal", "Primary certificate SHA‑256")} <input name="pin" pattern="[0-9A-Fa-f]{64}" required/></label>
          <label>{t("URL HTTPS de l’API Zabbix", "Zabbix HTTPS API URL")} <input name="zabbix" type="url" required/></label>
          <label>{t("Identifiant du déclencheur Zabbix", "Zabbix trigger identifier")} <input name="trigger" inputMode="numeric" pattern="[0-9]{1,20}" required/></label>
          <label>{t("Jeton de lecture Zabbix", "Zabbix read token")} <input name="zabbixToken" type="password" autoComplete="off" minLength={32} maxLength={256} required/></label>
        </>}
        <label>{t("Motif", "Reason")} <input name="reason" required maxLength={1024}/></label>
        <button className="primary">{t("Enregistrer la configuration", "Save configuration")}</button>
        <button type="button" className="secondary" onClick={() => setSetup(false)}>{t("Annuler", "Cancel")}</button>
      </fieldset>
    </form>}
    {eligible && <form onSubmit={e => void submit(e, false)}>
      <fieldset disabled={busy}>
        <label><input type="checkbox" required checked={confirmed} onChange={e => setConfirmed(e.target.checked)}/>
          {status?.role === "primary" ? t("Je confirme l’arrêt du moteur VPN et la libération de son adresse.", "I confirm stopping the VPN engine and releasing its address.")
            : t("J’ai vérifié que le principal est isolé et restera empêché de reprendre cette adresse.", "I verified that the primary is isolated and will remain unable to reclaim this address.")}</label>
        <label>{t("Motif", "Reason")} <input name="reason" required maxLength={1024}/></label>
        <button className="primary" disabled={!confirmed}>{status?.role === "primary" ? t("Retirer le principal", "Withdraw primary") : t("Reprendre manuellement", "Take over manually")}</button>
      </fieldset>
    </form>}
  </section>;
}
