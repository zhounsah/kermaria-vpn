import { useState, type FormEvent } from "react";
import { MockSections } from "./MockSections";
import { mockTokens, mockDashboard, mockCreateHub, mockCreateEngineHub, mockDeleteEngineHub, mockSessionTargets, mockDisconnectSession } from "./mock";

const pages = [["dashboard", "Tableau de bord"], ["servers", "Serveurs et HA"], ["hubs", "Hubs"], ["ports", "Ports"], ["clients", "Clients"], ["listeners", "Listeners VPN"], ["updates", "Mises à jour"], ["identities", "Identités"], ["policies", "Politiques"], ["audit", "Journal"], ["settings", "Paramètres"]] as const;
export function MockApp() {
  const [token, setToken] = useState(mockTokens.admin as string), [page, setPage] = useState<string>("dashboard");
  const [version, setVersion] = useState(0), [message, setMessage] = useState("");
  const data = mockDashboard(token), admin = token === mockTokens.admin;
  const refresh = () => setVersion(v => v + 1);
  function create(event: FormEvent<HTMLFormElement>, engine: boolean) {
    event.preventDefault(); const form = event.currentTarget, fields = new FormData(form);
    try {
      const id = String(fields.get("id") ?? ""), name = String(fields.get("name") ?? ""), reason = String(fields.get("reason") ?? "");
      if (engine) mockCreateEngineHub(token, id, name, reason); else mockCreateHub(token, id, name, reason);
      form.reset(); refresh(); setMessage("Modification fictive enregistrée en mémoire.");
    } catch { setMessage("Action fictive refusée : vérifiez les champs et les droits."); }
  }
  return <div className="app" data-mock-version={version}>
    <header className="topbar"><strong>Kermaria VPN</strong><span className="lab-pill">DÉMONSTRATION LAB_ONLY</span></header>
    <div className="shell"><aside className="sidebar"><nav aria-label="Navigation de démonstration">{pages.map(([id, label]) => <button key={id} className={`nav-item ${page === id ? "active" : ""}`} onClick={() => { setPage(id); setMessage(""); }}>{label}</button>)}</nav></aside><div className="workspace"><main>
      <div className="mock-launch"><strong>Données fictives</strong><span>Aucun backend contacté. Modifications temporaires et simulées.</span><label>Rôle <select value={token} onChange={e => { setToken(e.target.value); setMessage(""); }}><option value={mockTokens.admin}>Administrateur démo</option><option value={mockTokens.auditor}>Auditeur démo</option></select></label></div>
      <div className="page-title"><h1>{pages.find(([id]) => id === page)?.[1]}</h1></div>{message && <p role="status">{message}</p>}
      {["servers", "identities", "policies", "settings"].includes(page) && <MockSections page={page} role={admin ? "admin" : "auditor"}/>}
      {(page === "dashboard" || page === "hubs") && <>
        <section className="panel"><div className="panel-heading"><h2>Hubs administratifs fictifs</h2></div><div className="table-wrap"><table><thead><tr><th>Identifiant</th><th>Nom</th><th>État</th></tr></thead><tbody>{data.hubs.map(h => <tr key={h.id}><td>{h.id}</td><td>{h.name}</td><td>Simulé</td></tr>)}</tbody></table></div></section>
        <section className="panel"><div className="panel-heading"><h2>Hubs moteur fictifs</h2></div><div className="table-wrap"><table><thead><tr><th>Identifiant</th><th>Ports fictifs</th><th>Action</th></tr></thead><tbody>{data.engine.hubs.map(h => <tr key={h.id}><td>{h.id}</td><td>{h.ports.length}</td><td><button className="secondary" disabled={!admin || h.ports.length > 0} onClick={() => { try { mockDeleteEngineHub(token, h.id, "Démonstration"); refresh(); } catch { setMessage("Suppression fictive refusée."); } }}>Supprimer</button></td></tr>)}</tbody></table></div></section>
        {admin && <section className="panel"><div className="panel-heading"><h2>Créer un hub fictif</h2></div>{[false, true].map(engine => <form className="login-bar" key={String(engine)} onSubmit={e => create(e, engine)}><label>Identifiant <input name="id" required pattern="[A-Za-z0-9_-]{1,64}" /></label><label>Nom <input name="name" required /></label><label>Motif <input name="reason" required minLength={3}/></label><button className="primary">Créer {engine ? "moteur" : "administratif"}</button></form>)}</section>}
      </>}
      {page === "ports" && <section className="panel"><div className="panel-heading"><h2>Ports fictifs</h2></div><div className="table-wrap"><table><thead><tr><th>Hub</th><th>Port</th><th>État simulé</th></tr></thead><tbody>{data.engine.hubs.flatMap(h => h.ports.map(p => <tr key={`${h.id}/${p.id}`}><td>{h.id}</td><td>{p.id}</td><td>{p.state}</td></tr>))}</tbody></table></div></section>}
      {page === "clients" && <section className="panel"><div className="panel-heading"><h2>Sessions fictives</h2></div><div className="table-wrap"><table><thead><tr><th>Hub</th><th>Port</th><th>Action</th></tr></thead><tbody>{(admin ? mockSessionTargets(token, data.organization) : []).map(s => <tr key={`${s.hubId}/${s.portId}`}><td>{s.hubId}</td><td>{s.portId}</td><td><button className="secondary" onClick={() => { mockDisconnectSession(token, s, "Démonstration"); refresh(); }}>Déconnecter fictivement</button></td></tr>)}</tbody></table>{!admin && <p>Sessions fictives : {data.engine.sessions.length}</p>}</div></section>}
      {page === "audit" && <section className="panel"><div className="panel-heading"><h2>Journal fictif</h2></div><div className="table-wrap"><table><thead><tr><th>Date</th><th>Acteur</th><th>Action</th><th>Résultat</th></tr></thead><tbody>{data.audit.map((a, i) => <tr key={`${a.At}/${i}`}><td>{a.At}</td><td>{a.Actor}</td><td>{a.Action}</td><td>{a.Result}</td></tr>)}</tbody></table></div></section>}
      {(page === "listeners" || page === "updates") && <section className="panel"><div className="empty">Cette page réelle n’est pas simulée. Aucun backend n’est contacté.</div></section>}
    </main></div></div>
  </div>;
}
