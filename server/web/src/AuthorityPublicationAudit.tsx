import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";
import { isObject } from "./localHubAccountApi";

type Publication = { revision: string; issuedAt: number; expiresAt: number; owner: string; custodian: string; policySha256: string };

function readAudit(value: unknown, organizationId: string, authorityId: string): Publication[] {
  if (!isObject(value) || value.organizationId !== organizationId || value.authorityId !== authorityId || value.chainVerified !== true ||
    !Array.isArray(value.publications) || value.publications.length < 1 || value.publications.length > 256 ||
    !value.publications.every(item => isObject(item) && typeof item.revision === "string" && /^[1-9][0-9]{0,19}$/.test(item.revision) &&
      typeof item.issuedAt === "number" && Number.isSafeInteger(item.issuedAt) && item.issuedAt >= 0 &&
      typeof item.expiresAt === "number" && Number.isSafeInteger(item.expiresAt) && item.expiresAt > item.issuedAt && item.expiresAt <= 253402300799 &&
      typeof item.owner === "string" && typeof item.custodian === "string" &&
      typeof item.policySha256 === "string" && /^[a-f0-9]{64}$/.test(item.policySha256))) throw new Error("invalid_audit");
  return value.publications as Publication[];
}

export default function AuthorityPublicationAudit({ organizationId, authorityId, token }: { organizationId: string; authorityId: string; token: string }) {
  const { t, language } = useLanguage();
  const [open, setOpen] = useState(false);
  const [audit, setAudit] = useState<"loading" | "unavailable" | Publication[]>("loading");
  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    setAudit("loading");
    void (async () => {
      try {
        const response = await fetch(`/api/v1/policy-authoring/authorities/${encodeURIComponent(authorityId)}/history`, {
          credentials: "same-origin", cache: "no-store", signal: controller.signal, headers: token ? { Authorization: `Bearer ${token}` } : {}
        });
        if (!response.ok) throw new Error("unavailable");
        const rows = readAudit(await response.json(), organizationId, authorityId);
        if (!controller.signal.aborted) setAudit(rows);
      } catch { if (!controller.signal.aborted) setAudit("unavailable"); }
    })();
    return () => controller.abort();
  }, [open, organizationId, authorityId, token]);
  const date = (time: number) => new Date(time * 1000).toLocaleString(language);
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>{t("Audit des publications", "Publication audit")}</summary>
    {open && (audit === "loading" ? <p role="status">{t("Vérification de la chaîne…", "Verifying the chain…")}</p> :
      audit === "unavailable" ? <p role="status">{t("Historique vérifié indisponible pour cette autorité.", "Verified history unavailable for this authority.")}</p> :
      <><p>{t("Publications vérifiées jusqu’au point de contrôle enregistré.", "Publications verified through the registered checkpoint.")}</p>
        <div className="table-wrap"><table><thead><tr>
          <th>{t("Révision", "Revision")}</th><th>{t("Publication", "Published")}</th><th>{t("Expiration", "Expiry")}</th>
          <th>{t("Propriétaire et dépositaire", "Owner and custodian")}</th><th>SHA-256</th>
        </tr></thead><tbody>{audit.map(row => <tr key={row.revision}>
          <td>{row.revision}</td><td>{date(row.issuedAt)}</td><td>{date(row.expiresAt)}</td>
          <td>{row.owner} / {row.custodian}</td><td><code>{row.policySha256}</code></td>
        </tr>)}</tbody></table></div></>)}
  </details>;
}
