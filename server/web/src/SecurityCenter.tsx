import { useCallback, useEffect, useState } from "react";
import EngineConnectionWizard from "./EngineConnectionWizard";
import "./SecurityCenter.css";

type Props={organizations:Array<{id:string;name:string}>;token?:string;onClose:()=>void};
type Certificate={available:boolean;subject?:string;issuer?:string;sha256?:string;serialNumber?:string;notBefore?:string;notAfter?:string;dateValid?:boolean};
type Crl={configured:boolean;available:boolean;sha256?:string;bytes?:number};
type Snapshot={available:true;organizationId:string;serviceState:string;identityDirectoryLinked:boolean;serverCertificate:Certificate;clientAuthority:Certificate;baseCrl:Crl;deltaCrl:Crl};
function object(value:unknown):value is Record<string,unknown>{return value!==null&&typeof value==="object"&&!Array.isArray(value);}
function date(value?:string){if(!value)return "Non disponible";const parsed=new Date(value);return Number.isNaN(parsed.getTime())?"Non disponible":parsed.toLocaleString("fr-FR");}
function unavailable(reason:unknown){
 switch(reason){
  case "engine_service_absent":return "Aucun service moteur Kermaria n’est configuré sur ce serveur. L’installation de la console ne crée pas de moteur VPN autorisé.";
  case "engine_organization_mismatch":return "Le moteur installé appartient à une autre organisation. Choisissez son organisation pour consulter ses certificats.";
  case "engine_authorization_expired":return "Le profil du moteur a expiré. Ses informations ne peuvent pas être validées.";
  case "release_signer_mismatch":return "La signature du moteur ne correspond pas à cette installation. Le raccordement est refusé.";
  default:return "Les informations du moteur ne sont pas accessibles. Vérifiez son raccordement avant de poursuivre.";
 }
}
function CertificateDetails({value,title}:{value:Certificate;title:string}){
 return <section className="sc-certificate"><h4>{title}</h4>{!value.available?<p>Certificat non disponible dans le profil du moteur.</p>:<>
  <dl><dt>Délivré à</dt><dd>{value.subject||"Non renseigné"}</dd><dt>Délivré par</dt><dd>{value.issuer||"Non renseigné"}</dd><dt>Valable à partir du</dt><dd>{date(value.notBefore)}</dd><dt>Valable jusqu’au</dt><dd>{date(value.notAfter)}</dd><dt>Numéro de série</dt><dd>{value.serialNumber}</dd><dt>Empreinte SHA-256</dt><dd className="sc-fingerprint">{value.sha256}</dd></dl>
  <p className={value.dateValid?"sc-date-ok":"sc-warning"}>{value.dateValid?"Le certificat est dans sa période de validité.":"Le certificat est expiré ou n’est pas encore valable."}</p>
 </>}</section>;
}
export default function SecurityCenter({organizations,token="",onClose}:Props){
 const [organization,setOrganization]=useState(organizations[0]?.id??"");
 const [snapshot,setSnapshot]=useState<Snapshot|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState("");
 const [wizard,setWizard]=useState(false);
 const load=useCallback(async()=>{
  setSnapshot(null);setError("");if(!organization)return;setBusy(true);
  try{
   const response=await fetch("/api/v1/engine-setup/security",{method:"POST",credentials:"same-origin",cache:"no-store",headers:{"Content-Type":"application/json",...(token?{Authorization:`Bearer ${token}`}:{})},body:JSON.stringify({organizationId:organization})});
   if(!response.ok)throw new Error(response.status===401?"Reconnectez-vous avec votre accès administrateur.":"Impossible de consulter les certificats du moteur.");
   const data:unknown=await response.json();if(!object(data))throw new Error("Réponse du serveur non reconnue.");
   if(data.available!==true){setError(unavailable(data.reason));return;}
   if(data.organizationId!==organization||typeof data.serviceState!=="string"||!object(data.serverCertificate)||!object(data.clientAuthority)||!object(data.baseCrl)||!object(data.deltaCrl))throw new Error("Réponse du serveur non reconnue.");
   setSnapshot(data as Snapshot);
  }catch(e){setError(e instanceof Error?e.message:"Service indisponible.");}finally{setBusy(false);}
 },[organization,token]);
 useEffect(()=>{void load();},[load]);
 if(wizard)return <EngineConnectionWizard organizationId={organization} token={token} disabled={busy} onClose={()=>{setWizard(false);void load();}}/>;
 return <div className="sc-overlay"><div role="dialog" aria-modal="true" aria-labelledby="sc-title" className="sc-dialog">
  <header><div><h2 id="sc-title">Certificats et sécurité</h2><p>Consultez le certificat du serveur et les autorités utilisées pour identifier les clients.</p></div><button type="button" className="secondary" onClick={onClose}>Fermer</button></header>
  {organizations.length===0?<section className="sc-message"><h3>Aucune organisation enregistrée</h3><p>Créez d’abord votre organisation et votre hub depuis la fenêtre du serveur. Aucun certificat ni aucune autorité ne sera créé automatiquement.</p></section>:<>
   <div className="sc-toolbar"><label>Organisation<select value={organization} onChange={e=>setOrganization(e.target.value)} disabled={busy}>{organizations.map(o=><option key={o.id} value={o.id}>{o.name} ({o.id})</option>)}</select></label><button type="button" className="secondary" disabled={busy} onClick={()=>void load()}>Actualiser</button><button type="button" className="primary" disabled={busy} onClick={()=>setWizard(true)}>Vérifier le raccordement du moteur</button></div>
   {busy&&<p role="status">Lecture des informations du moteur…</p>}{error&&<p className="sc-message" role="alert">{error}</p>}
   {snapshot&&<><p className="sc-state">Service moteur : <strong>{snapshot.serviceState==="Running"?"Démarré":snapshot.serviceState==="Stopped"?"Arrêté":"En transition"}</strong> · Annuaire : <strong>{snapshot.identityDirectoryLinked?"raccordé dans le profil":"non raccordé dans le profil"}</strong></p>
    <CertificateDetails title="Certificat du serveur VPN" value={snapshot.serverCertificate}/><CertificateDetails title="Autorité de certification des clients" value={snapshot.clientAuthority}/>
    <section className="sc-certificate"><h4>Révocation des certificats</h4><table><thead><tr><th>Liste</th><th>Fichier</th><th>Empreinte SHA-256</th></tr></thead><tbody>{[["Liste principale",snapshot.baseCrl],["Mise à jour complémentaire",snapshot.deltaCrl]].map(([label,value])=>{const crl=value as Crl;return <tr key={String(label)}><td>{String(label)}</td><td>{!crl.configured?"Non configuré":crl.available?"Lisible":"Indisponible ou illisible"}</td><td className="sc-fingerprint">{crl.sha256??"—"}</td></tr>;})}</tbody></table><p>Le moteur vérifie la signature et l’actualité des listes avant d’autoriser le trafic. Leur lecture ici ne confirme pas ces vérifications.</p></section>
   </>}
  </>}
  <footer><strong>Consultation des certificats</strong><p>La sélection et le remplacement des certificats dans cette fenêtre ne sont pas encore disponibles. Les paramètres PKI avancés décrivent des extensions ; ils ne configurent pas les certificats du moteur.</p></footer>
 </div></div>;
}
