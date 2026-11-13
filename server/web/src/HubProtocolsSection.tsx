import { useCallback, useEffect, useState } from "react";
import { loadHubProtocols, type HubProtocolInventory } from "./hubProtocolApi";

export function HubProtocolsSection({
  organization, language
}: { organization: string; language: "fr" | "en" }) {
  const [inventory, setInventory] = useState<HubProtocolInventory | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const refresh = useCallback(async () => {
    setLoading(true);
    setError("");
    try { setInventory(await loadHubProtocols(organization)); }
    catch { setInventory(null); setError(language === "fr" ?
      "Aucune politique signée vérifiable n'a été lue depuis le moteur Rust." :
      "No verifiable signed policy was received from the Rust engine."); }
    finally { setLoading(false); }
  }, [organization, language]);
  useEffect(() => { void refresh(); }, [refresh]);
  const fr = language === "fr";
  return (
    <section className="panel">
      <div className="panel-heading">
        <h2>{fr ? "Protocoles autorisés par hub" : "Protocols authorized per hub"}</h2>
        <button type="button" className="secondary" onClick={() => void refresh()} disabled={loading}>
          {fr ? "Actualiser" : "Refresh"}
        </button>
      </div>
      <p className="panel-note">
        {fr ?
          "Droits issus de la politique signée en vigueur. Un protocole autorisé n'est pas forcément installé, joignable ou connecté." :
          "Grants from the current signed policy. Authorization does not prove an installed, reachable, or connected provider."}
      </p>
      {error && <p role="status">{error}</p>}
      {!error && loading && <p role="status">{fr ? "Lecture du moteur..." : "Reading engine..."}</p>}
      {!error && inventory && (
        <>
          <p className="panel-note">
            {fr ? "Révision signée" : "Signed revision"}: {inventory.policyRevision}
          </p>
          <div className="table-wrap">
            <table>
              <thead><tr>
                <th>Hub</th>
                <th>{fr ? "Protocoles autorisés" : "Authorized protocols"}</th>
                <th>{fr ? "État des moteurs" : "Provider status"}</th>
              </tr></thead>
              <tbody>
                {inventory.hubs.map(hub => <tr key={hub.id}>
                  <td>{hub.id}</td>
                  <td>{hub.authorizedProtocols.length ? hub.authorizedProtocols.join(", ") :
                    (fr ? "Aucun" : "None")}</td>
                  <td>{fr ? "Disponibilité non vérifiée" : "Runtime not verified"}</td>
                </tr>)}
                {inventory.hubs.length === 0 && <tr><td colSpan={3}>
                  {fr ? "Aucun hub autorisé dans la politique active." : "No authorized hub in the active policy."}
                </td></tr>}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}