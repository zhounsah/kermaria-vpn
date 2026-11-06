import { useEffect, useRef, useState, type FormEvent } from "react";
import { canUse, listEffectiveSessions, readEffectiveL3, validProviderInventory, ProviderPlanAttempt, type Capabilities, type EffectiveSessionList, type PlanSelection, type ProviderInventory } from "./api";

const text = {
  fr: { hint: "Sélectionnez une session authentifiée et confirmez tous les droits L3 affichés. La demande ne réserve ni n'active de connexion ; aucun repli automatique.", session: "Session authentifiée", load: "Lecture des sessions et du droit L3…", unavailable: "Sessions ou droit L3 indisponibles ou incohérents.", none: "Aucune session authentifiée observée.", noGrant: "Aucun droit L3 utilisable pour cette session.", revision: "Révision", hash: "Empreinte de politique", provider: "Identifiant du provider", protocol: "Protocole", routes: "Routes autorisées à confirmer", dns: "Suffixes DNS autorisés à confirmer", noDns: "Aucun suffixe DNS autorisé.", reason: "Motif", submit: "Demander une planification", unsupported: "non pris en charge", result: "Planification indisponible (503) : aucune connexion ni activation confirmée.", error: "Demande refusée ou données modifiées : rechargez la session et son droit L3." },
  en: { hint: "Select an authenticated session and confirm every listed L3 grant. No connection is reserved or activated; no fallback.", session: "Authenticated session", load: "Reading sessions and L3 grant…", unavailable: "Sessions or L3 grant unavailable or inconsistent.", none: "No authenticated session observed.", noGrant: "No usable L3 grant for this session.", revision: "Revision", hash: "Policy fingerprint", provider: "Provider ID", protocol: "Protocol", routes: "Confirm authorized routes", dns: "Confirm authorized DNS suffixes", noDns: "No authorized DNS suffixes.", reason: "Reason", submit: "Request a plan", unsupported: "unsupported", result: "Planning unavailable (503): no connection or activation confirmed.", error: "Request denied or data changed: reload the session and L3 grant." }
};

export function ProviderPlanForm({ language, csrf, organization, capabilities, inventory, disabled }: { language: "fr" | "en"; csrf: string; organization: string; capabilities: Capabilities; inventory: ProviderInventory | null; disabled: boolean }) {
  const m = text[language];
  const [sessions, setSessions] = useState<EffectiveSessionList | null>(null);
  const [selected, setSelected] = useState("");
  const [selection, setSelection] = useState<PlanSelection | null>(null);
  const [routes, setRoutes] = useState<string[]>([]);
  const [dns, setDns] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(false);
  const [result, setResult] = useState(false);
  const [busy, setBusy] = useState(false);
  const attempt = useRef(new ProviderPlanAttempt());
  const epoch = useRef(0);
  const current = useRef({ csrf, organization, capabilities, inventory, disabled });
  current.current = { csrf, organization, capabilities, inventory, disabled };
  const eligible = !!csrf && capabilities.mode === "LAB_ONLY" && capabilities.organization === organization && capabilities.role === "admin" && canUse(capabilities, "engine.provider.plan") && validProviderInventory(inventory, organization);

  useEffect(() => {
    const version = ++epoch.current;
    setSessions(null); setSelection(null); setSelected(""); setRoutes([]); setDns([]); setError(false); setResult(false);
    if (eligible) {
      setLoading(true);
      void listEffectiveSessions(organization).then(value => { if (epoch.current === version) setSessions(value); })
        .catch(() => { if (epoch.current === version) setError(true); })
        .finally(() => { if (epoch.current === version) setLoading(false); });
    } else setLoading(false);
    return () => { epoch.current++; };
  }, [csrf, organization, capabilities, inventory, eligible]);

  async function choose(value: string) {
    const version = ++epoch.current;
    setSelected(value); setSelection(null); setRoutes([]); setDns([]); setError(false); setResult(false);
    const session = sessions?.sessions.find(s => `${s.hubId}/${s.portId}/${s.generation}` === value);
    if (!session || !sessions) return;
    setLoading(true);
    try {
      const grant = await readEffectiveL3(organization, sessions.revision, session);
      if (epoch.current === version) {
        if (grant && grant.routes.length > 0) setSelection({ session, revision: sessions.revision, grant });
        else { setSelected(""); setError(true); }
      }
    } catch { if (epoch.current === version) { setSelected(""); setError(true); } }
    finally { if (epoch.current === version) setLoading(false); }
  }
  const confirmed = !!selection && selection.grant.routes.every(r => routes.includes(r.prefix)) && selection.grant.dns.every(d => dns.includes(d.suffix));
  const toggle = (set: React.Dispatch<React.SetStateAction<string[]>>, item: string, checked: boolean) => set(old => checked ? [...old, item] : old.filter(x => x !== item));
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!eligible || disabled || busy || loading || !selection || !confirmed) return;
    const fields = new FormData(event.currentTarget);
    const version = epoch.current;
    const original = current.current;
    const isCurrent = () => epoch.current === version && current.current.csrf === original.csrf && current.current.organization === original.organization && current.current.capabilities === original.capabilities && current.current.inventory === original.inventory && !current.current.disabled;
    setBusy(true); setError(false); setResult(false);
    try {
      await attempt.current.submit({ ...original, isCurrent }, selection, { providerId: String(fields.get("providerId") ?? ""), protocol: String(fields.get("protocol") ?? ""), routes, dnsSuffixes: dns, reason: String(fields.get("reason") ?? "") });
      if (isCurrent()) setResult(true);
    } catch { if (isCurrent()) { setError(true); setSelected(""); setSelection(null); setRoutes([]); setDns([]); } }
    finally { setBusy(false); }
  }
  return <>
    <p className="panel-note">{m.hint}</p>
    {loading && <p role="status">{m.load}</p>}
    {(!eligible || error) && <p role="alert">{m.unavailable}</p>}
    {eligible && sessions && sessions.sessions.length === 0 && <p>{m.none}</p>}
    <form className="plan-form" onSubmit={event => void submit(event)} onChange={() => setResult(false)}>
      <fieldset disabled={!eligible || busy || disabled}>
        <label>{m.session}<select value={selected} disabled={loading || !sessions?.sessions.length} onChange={event => void choose(event.target.value)}><option value="">—</option>{sessions?.sessions.map(s => <option key={`${s.hubId}/${s.portId}/${s.generation}`} value={`${s.hubId}/${s.portId}/${s.generation}`}>{s.hubId} / {s.portId} / {s.generation}</option>)}</select></label>
        {selection && <div className="policy-grant"><p>{m.revision} : {selection.revision}</p><p>{m.hash} : <code>{selection.grant.policySha256}</code></p>
          <h3>{m.routes}</h3>{selection.grant.routes.map(route => <label className="plan-option" key={route.prefix}><input type="checkbox" checked={routes.includes(route.prefix)} onChange={event => toggle(setRoutes, route.prefix, event.target.checked)}/> {route.prefix} → {route.nextHop}</label>)}
          <h3>{m.dns}</h3>{selection.grant.dns.length ? selection.grant.dns.map(item => <label className="plan-option" key={item.suffix}><input type="checkbox" checked={dns.includes(item.suffix)} onChange={event => toggle(setDns, item.suffix, event.target.checked)}/> {item.suffix} → {item.servers.join(", ")}</label>) : <p>{m.noDns}</p>}
        </div>}
        <label>{m.provider}<input name="providerId" required maxLength={64} pattern="[A-Za-z0-9_\-]+" /></label>
        <label>{m.protocol}<select name="protocol" required defaultValue=""><option value="" disabled>—</option>{eligible && inventory.providers.map(p => <option key={p.id} value={p.id} disabled={p.state === "unsupported" || !p.l3}>{p.id.toUpperCase()}{p.state === "unsupported" ? ` — ${m.unsupported}` : ""}</option>)}</select></label>
        <label>{m.reason}<input name="reason" required minLength={3} maxLength={200} /></label>
        <button className="secondary" disabled={!confirmed || loading}>{m.submit}</button>
      </fieldset>
    </form>
    {result && <p role="status">{m.result}</p>}
  </>;
}
