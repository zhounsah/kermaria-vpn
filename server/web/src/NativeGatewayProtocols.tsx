import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";
import { auditHeaders } from "./auditReason";
import { isObject } from "./localHubAccountApi";

const route = "/api/v1/administration/native-gateway/protocols";
const names = {
  ikev2: "IKEv2",
  l2tp_ipsec: "L2TP/IPsec",
  wireguard: "WireGuard",
  openvpn: "OpenVPN",
} as const;
type Protocol = keyof typeof names;
type Snapshot = { state: "not_configured" | "stopped" | "unavailable" } | {
  state: "ready"; revision: number; provisioned: Protocol[]; enabled: Protocol[]; canChange: boolean; recipe: boolean;
};

function isProtocolSet(value: unknown): value is Protocol[] {
  return Array.isArray(value) && value.length <= 4 && new Set(value).size === value.length &&
    value.every(item => typeof item === "string" && Object.hasOwn(names, item));
}

function parseSnapshot(value: unknown): Snapshot {
  if (!isObject(value)) throw new Error("native_gateway_unavailable");
  if (value.state === "not_configured" || value.state === "stopped" || value.state === "unavailable") return { state: value.state };
  if (value.state !== "ready" || typeof value.revision !== "number" || !Number.isSafeInteger(value.revision) || value.revision < 1 ||
      typeof value.canChange !== "boolean" || (value.recipe !== undefined && typeof value.recipe !== "boolean") ||
      !isProtocolSet(value.provisioned) || !isProtocolSet(value.enabled) ||
      !value.enabled.every(item => (value.provisioned as Protocol[]).includes(item)))
    throw new Error("native_gateway_unavailable");
  return { state: value.state, revision: value.revision, provisioned: value.provisioned, enabled: value.enabled,
    canChange: value.canChange, recipe: value.recipe === true };
}

export default function NativeGatewayProtocols({ token, refresh }: { token: string; refresh: number }) {
  const { t } = useLanguage();
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [selection, setSelection] = useState<Protocol[]>([]);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);
  const dirty = snapshot?.state === "ready" && (
    selection.length !== snapshot.enabled.length || !selection.every(item => snapshot.enabled.includes(item)));

  useEffect(() => {
    const controller = new AbortController();
    setSnapshot(null);
    setNotice("");
    void fetch(route, { credentials: "same-origin", cache: "no-store",
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]) })
      .then(async response => {
        if (!response.ok) throw new Error();
        const result = parseSnapshot(await response.json());
        if (controller.signal.aborted) return;
        setSnapshot(result);
        setSelection(result.state === "ready" ? result.enabled : []);
      }).catch(() => {
        if (!controller.signal.aborted) setSnapshot({ state: "unavailable" });
      });
    return () => controller.abort();
  }, [token, refresh, reload]);

  async function apply() {
    if (snapshot?.state !== "ready" || !snapshot.canChange || !dirty || busy) return;
    setBusy(true); setNotice(""); setError("");
    try {
      const response = await fetch(route, { method: "PUT", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...auditHeaders(t("Modification des protocoles natifs autorisés", "Change allowed native protocols")) },
        body: JSON.stringify({ expectedRevision: snapshot.revision, enabledProtocols: selection,
          ...(snapshot.recipe ? { expectedRecipe: true } : {}) }) });
      const value: unknown = await response.json();
      if (!response.ok) throw new Error(isObject(value) && typeof value.error === "string" ? value.error : "native_protocol_selection_unconfirmed");
      const result = parseSnapshot(value);
      if (result.state !== "ready" || result.recipe !== snapshot.recipe || result.enabled.length !== selection.length ||
          !selection.every(item => result.enabled.includes(item))) throw new Error("native_protocol_selection_unconfirmed");
      setSnapshot(result);
      setSelection(result.enabled);
      setNotice(result.recipe ? t("Le banc isolé confirme l’état des protocoles.", "The isolated test gateway confirmed the protocol state.") :
        t("La passerelle confirme la sélection pour les nouvelles connexions.", "The gateway confirms the selection for new connections."));
    } catch (failure) {
      const code = failure instanceof Error ? failure.message : "";
      setError(code === "native-protocols-in-use" ? t("Une connexion native est en cours. Réessayez après sa fermeture.", "A native connection is in progress. Retry after it closes.") :
        code === "native-protocols-changed" ? t("La sélection a changé. Vérifiez la sélection actualisée.", "The selection changed. Review the refreshed selection.") :
        t("Modification non confirmée. Vérifiez l’état actualisé de la passerelle.", "The change was not confirmed. Check the refreshed gateway status."));
      setReload(value => value + 1);
    } finally { setBusy(false); }
  }

  return <section aria-label={t("Passerelle native", "Native gateway")}>
    <h3>{t("Passerelle native", "Native gateway")}</h3>
    {error && <p role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {snapshot === null ? <p role="status">{t("Lecture de la passerelle…", "Reading gateway status…")}</p> :
      snapshot.state !== "ready" ? <p role="status">{snapshot.state === "not_configured"
        ? t("Passerelle IKEv2, L2TP/IPsec et WireGuard non configurée sur ce serveur.", "The IKEv2, L2TP/IPsec, and WireGuard gateway is not configured on this server.")
        : snapshot.state === "stopped" ? t("Passerelle arrêtée.", "Gateway stopped.") :
          t("La passerelle n’a pas confirmé son état.", "The gateway has not confirmed its state.")}</p> : <>
        {snapshot.recipe && <p>{t("Recette isolée. Seuls les clients du banc peuvent utiliser ces protocoles.",
          "Isolated testing. Only test clients can use these protocols.")}</p>}
        <fieldset disabled={busy || !snapshot.canChange}>
          <legend>{snapshot.recipe ? t("Protocoles du banc de recette", "Test gateway protocols") :
            t("Protocoles autorisés pour les nouvelles connexions", "Protocols allowed for new connections")}</legend>
          {Object.entries(names).filter(([key]) => (!snapshot.recipe || key !== "wireguard") &&
            (key !== "openvpn" || snapshot.provisioned.includes("openvpn"))).map(([key, label]) => {
            const protocol = key as Protocol;
            const provisioned = snapshot.provisioned.includes(protocol);
            return <div key={protocol}><label>
              <input type="checkbox" checked={selection.includes(protocol)} disabled={!provisioned}
                onChange={event => setSelection(current => event.target.checked ? [...current, protocol] : current.filter(item => item !== protocol))}/>
              {" "}{label}
            </label>{!provisioned && <> · {t("Non configuré", "Unconfigured")}</>}</div>;
          })}
        </fieldset>
        {!snapshot.canChange && <p role="status">{t("Modification indisponible pour le moment.", "Changes are currently unavailable.")}</p>}
        <p><button type="button" className="primary" disabled={busy || !dirty || !snapshot.canChange}
          onClick={() => void apply()}>{t("Appliquer", "Apply")}</button></p>
      </>}
  </section>;
}
