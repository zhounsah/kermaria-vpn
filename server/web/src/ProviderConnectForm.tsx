import { useState, type FormEvent } from "react";
import { canUse, ProviderConnectAttempt, validProviderInventory, type Capabilities, type ProviderInventory } from "./api";

const messages = {
  fr: { hint: "Demande explicite LAB_ONLY, sans repli automatique. Les fournisseurs non pris en charge ne peuvent pas être sélectionnés.", blocked: "Demande indisponible : inventaire ou autorisation manquante ou incohérente.", provider: "Identifiant du fournisseur", protocol: "Protocole", layer: "Couche", routes: "Préfixes IPv4 (séparés par des virgules)", dns: "Suffixes DNS (séparés par des virgules)", reason: "Motif", submit: "Demander la connexion", unsupported: "non pris en charge", unavailable: "Connexion indisponible : aucune activation n’a été confirmée.", error: "Demande refusée ou réponse indisponible. Aucun état connecté n’est confirmé." },
  en: { hint: "Explicit LAB_ONLY request, with no automatic fallback. Unsupported providers cannot be selected.", blocked: "Request unavailable: inventory or authorization is missing or inconsistent.", provider: "Provider identifier", protocol: "Protocol", layer: "Layer", routes: "IPv4 prefixes (comma separated)", dns: "DNS suffixes (comma separated)", reason: "Reason", submit: "Request connection", unsupported: "unsupported", unavailable: "Connection unavailable: no activation was confirmed.", error: "Request denied or response unavailable. No connected state is confirmed." }
};

export function ProviderConnectForm({ language, csrf, organization, capabilities, inventory, disabled, attempt }: { language: "fr" | "en"; csrf: string; organization: string; capabilities: Capabilities; inventory: ProviderInventory | null; disabled: boolean; attempt: ProviderConnectAttempt }) {
  const m = messages[language];
  const [protocol, setProtocol] = useState("");
  const [layer, setLayer] = useState("");
  const [pending, setPending] = useState(false);
  const [result, setResult] = useState<"" | "unavailable" | "error">("");
  const eligible = !!csrf && capabilities.mode === "LAB_ONLY" && capabilities.organization === organization && capabilities.role === "admin" && canUse(capabilities, "engine.provider.connect") && validProviderInventory(inventory, organization);
  const selected = eligible ? inventory.providers.find(p => p.id === protocol) : undefined;
  const selectable = !!selected && selected.state !== "unsupported" && ((layer === "L3" && selected.l3) || (layer === "L2" && protocol === "quic" && selected.l2));
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!eligible || !selectable || pending || disabled) return;
    const form = new FormData(event.currentTarget);
    const list = (name: string) => String(form.get(name) ?? "").split(",").map(s => s.trim()).filter(Boolean);
    setPending(true); setResult("");
    try {
      await attempt.submit({ csrf, organization, capabilities, inventory }, { providerId: String(form.get("providerId") ?? ""), protocol, layer, routes: list("routes"), dnsSuffixes: list("dnsSuffixes"), reason: String(form.get("reason") ?? "") });
      setResult("unavailable");
    } catch { setResult("error"); }
    finally { setPending(false); }
  }
  return <>
    <p className="panel-note">{m.hint}</p>
    {!eligible && <p role="status">{m.blocked}</p>}
    <form onSubmit={event => void submit(event)} onChange={() => setResult("")}>
      <fieldset disabled={!eligible || pending || disabled}>
        <label>{m.provider}<input name="providerId" required maxLength={64} pattern="[A-Za-z0-9_\-]+" /></label>
        <label>{m.protocol}<select name="protocol" required value={protocol} onChange={event => { setProtocol(event.target.value); setLayer(""); }}><option value="" disabled>—</option>{eligible && inventory.providers.map(p => <option key={p.id} value={p.id} disabled={p.state === "unsupported"}>{p.id.toUpperCase()}{p.state === "unsupported" ? ` — ${m.unsupported}` : ""}</option>)}</select></label>
        <label>{m.layer}<select name="layer" required value={layer} onChange={event => setLayer(event.target.value)}><option value="" disabled>—</option><option value="L2" disabled={!selected || protocol !== "quic" || !selected.l2}>L2</option><option value="L3" disabled={!selected?.l3}>L3</option></select></label>
        <label>{m.routes}<input name="routes" maxLength={4096} /></label>
        <label>{m.dns}<input name="dnsSuffixes" maxLength={4096} /></label>
        <label>{m.reason}<input name="reason" required minLength={3} maxLength={200} /></label>
        <button className="secondary" disabled={!selectable}>{m.submit}</button>
      </fieldset>
    </form>
    {result && <p role="status">{result === "unavailable" ? m.unavailable : m.error}</p>}
  </>;
}
