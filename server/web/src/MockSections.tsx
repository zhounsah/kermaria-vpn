import { useState } from "react";
import { Activity, Bell, KeyRound, Server, Settings, ShieldCheck, Users, Plus } from "lucide-react";

const demoServers = [
  { name: "VPN-LAB-A", endpoint: "vpn-a.demo.invalid", site: "Laboratoire A", state: "Principal", sessions: 2 },
  { name: "VPN-LAB-B", endpoint: "vpn-b.demo.invalid", site: "Laboratoire B", state: "Secours", sessions: 0 }
];
const initialRules = [
  { name: "Personnel", source: "10.10.0.0/24", target: "10.20.0.0/24", action: "Autoriser" },
  { name: "Invités", source: "10.30.0.0/24", target: "10.20.0.0/24", action: "Refuser" },
  { name: "Administration", source: "10.40.0.0/24", target: "Tous les hubs", action: "Autoriser" }
];
const initialUsers = [
  { name: "admin-demo", role: "Administrateur", state: "Actif" },
  { name: "auditeur-demo", role: "Auditeur", state: "Actif" },
  { name: "client-demo", role: "Client VPN", state: "Actif" }
];
function Head({ title, children }: { title: string; children: React.ReactNode }) {
  return <div className="mock-head"><h2>{title}</h2><span className="mock-pill">{children}</span></div>;
}
export function MockSections({ page, role }: { page: string; role: string }) {
  const admin = role === "admin";
  const [rules, setRules] = useState(initialRules);
  const [users, setUsers] = useState(initialUsers);
  const [notifications, setNotifications] = useState(true);
  const [reconnect, setReconnect] = useState(true);
  const [language, setLanguage] = useState("Français");
  const badge = "Données fictives · aucune connexion réseau";
  if (page === "servers") return <div className="mock-content">
    <Head title="Serveurs et haute disponibilité">{badge}</Head>
    <div className="mock-kpis"><div><span>Instances</span><strong>2</strong><small>Serveurs fictifs</small></div><div><span>Principal</span><strong>Actif</strong><small>VPN-LAB-A</small></div><div><span>Sessions</span><strong>2</strong><small>Simulées</small></div><div><span>Secours</span><strong>Prêt</strong><small>Aucun failover réel</small></div></div>
    <section className="panel"><div className="panel-heading"><h2><Server size={19}/> Instances VPN</h2></div><div className="table-wrap"><table><thead><tr><th>Nom</th><th>Point d'accès</th><th>Site</th><th>État</th><th>Sessions</th></tr></thead><tbody>{demoServers.map(s=><tr key={s.name}><td>{s.name}</td><td>{s.endpoint}</td><td>{s.site}</td><td><span className="mock-pill">{s.state}</span></td><td>{s.sessions}</td></tr>)}</tbody></table></div></section>
    <div className="mock-explainer"><Activity size={19}/> Le basculement et les états présentés ne correspondent à aucun serveur démarré.</div>
  </div>;
  if (page === "identities") return <div className="mock-content">
    <Head title="Identités et certificats">{badge}</Head>
    <section className="panel"><div className="panel-heading"><h2><Users size={19}/> Annuaire fictif</h2><button className="primary" disabled={!admin} onClick={()=>setUsers(v=>[...v,{name:"client-"+(v.length+1),role:"Client VPN",state:"Actif"}])}><Plus size={15}/> Ajouter un utilisateur</button></div>
      <div className="table-wrap"><table><thead><tr><th>Identité</th><th>Rôle</th><th>État</th><th>Certificat</th></tr></thead><tbody>{users.map(u=><tr key={u.name}><td>{u.name}</td><td>{u.role}</td><td>{u.state}</td><td>Certificat de démonstration</td></tr>)}</tbody></table></div>
    </section><div className="mock-explainer"><KeyRound size={19}/> Aucun vrai compte, SID, certificat ou secret n'est créé ni consulté.</div>
  </div>;
  if (page === "policies") return <div className="mock-content">
    <Head title="Politiques et règles d'accès">{badge}</Head>
    <section className="panel"><div className="panel-heading"><h2><ShieldCheck size={19}/> Règles ACL simulées</h2><button className="primary" disabled={!admin} onClick={()=>setRules(v=>[...v,{name:"Règle "+(v.length+1),source:"10.50.0.0/24",target:"Hub démo",action:"Refuser"}])}><Plus size={15}/> Nouvelle règle</button></div>
      <div className="table-wrap"><table><thead><tr><th>Nom</th><th>Source</th><th>Destination</th><th>Décision</th></tr></thead><tbody>{rules.map((r,i)=><tr key={i}><td>{r.name}</td><td>{r.source}</td><td>{r.target}</td><td><span className={r.action==="Autoriser"?"mock-status good":"mock-status denied"}>{r.action}</span></td></tr>)}</tbody></table></div>
    </section><div className="mock-explainer"><ShieldCheck size={19}/> Les politiques réelles restent contrôlées par le moteur et les signatures Ed25519 ; cette page n'en modifie aucune.</div>
  </div>;
  if (page === "settings") return <div className="mock-content">
    <Head title="Paramètres de démonstration">{badge}</Head>
    <section className="panel mock-preferences"><div className="panel-heading"><h2><Settings size={19}/> Préférences d'interface</h2></div>
      <label><span><strong>Notifications</strong><small>Alertes locales fictives</small></span><input type="checkbox" checked={notifications} onChange={e=>setNotifications(e.target.checked)}/></label>
      <label><span><strong>Reconnexion automatique</strong><small>Préférence UI sans effet réseau</small></span><input type="checkbox" checked={reconnect} onChange={e=>setReconnect(e.target.checked)}/></label>
      <label><span><strong>Langue préférée</strong><small>Préférence temporaire</small></span><select value={language} onChange={e=>setLanguage(e.target.value)}><option>Français</option><option>English</option></select></label>
    </section><div className="mock-explainer"><Bell size={19}/> Les choix sont conservés uniquement en mémoire. Recharger la page les réinitialise.</div>
  </div>;
  return null;
}
