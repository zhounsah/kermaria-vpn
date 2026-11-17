import { useEffect, useRef, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { useLanguage } from "./i18n";

type Organization = {id:string;name:string};
type Status = {catalogRevision:number|null; catalogStatus?:string; packages:{version:string;status:string;sha256:string}[]};
type Catalog = {revision:number; packages:{version:string;size:number;revoked:boolean}[]};

export default function CommercialUpdates({organizations, revision, token, disabled}: {organizations:Organization[];revision:number;token:string;disabled:boolean}) {
  const {t} = useLanguage();
  const [org,setOrg] = useState("");
  const [state,setState] = useState<"idle"|"loading"|"unconfigured"|"ready"|"error">("idle");
  const [status,setStatus] = useState<Status|null>(null), [catalog,setCatalog] = useState<Catalog|null>(null);
  const [catalogKey,setCatalogKey] = useState(""), [packageKey,setPackageKey] = useState(""), [reason,setReason] = useState("");
  const [catalogFile,setCatalogFile] = useState<File|null>(null), [packageFile,setPackageFile] = useState<File|null>(null), [version,setVersion] = useState("");
  const [busy,setBusy] = useState(false), [message,setMessage] = useState(""), [refresh,setRefresh] = useState(0);
  const keys = useRef(new Map<string,string>());
  const fileIds = useRef(new WeakMap<File,string>());
  const auth: Record<string,string> = token ? {Authorization:`Bearer ${token}`} : {};
  useEffect(() => {
    if (!org) {setState("idle");setStatus(null);setCatalog(null);return;}
    const controller = new AbortController(); setState("loading");setStatus(null);setCatalog(null);
    const base=`/api/v1/administration/updates/${encodeURIComponent(org)}`;
    void (async()=>{
      const response=await fetch(base,{credentials:"same-origin",cache:"no-store",headers:auth,signal:controller.signal});
      if(response.status===503){const result=await response.json();if(result?.reason==="updates_unconfigured"){setState("unconfigured");return;}}
      if(!response.ok)throw new Error();
      const result=await response.json(); const s=result?.status;
      if(result?.available!==true||result.organization!==org||!s||!(s.catalogRevision===null||Number.isSafeInteger(s.catalogRevision)&&s.catalogRevision>0)||!Array.isArray(s.packages)||s.packages.some((p:Status["packages"][number])=>!p||typeof p.version!=="string"||typeof p.sha256!=="string"||typeof p.status!=="string"))throw new Error();
      if(controller.signal.aborted)return;setStatus(s);setState("ready");
      if(s.catalogRevision!==null && s.catalogStatus==="stored"){
        const current=await fetch(base+"/catalog",{credentials:"same-origin",cache:"no-store",headers:auth,signal:controller.signal});
        if(!current.ok)throw new Error();const envelope=await current.json();
        if(envelope?.available!==true||envelope.organization!==org||typeof envelope.catalog?.payload!=="string")throw new Error();
        const parsed=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(envelope.catalog.payload),c=>c.charCodeAt(0))));
        if(parsed.organization!==org||parsed.revision!==s.catalogRevision||!Array.isArray(parsed.packages)||parsed.packages.length>256||parsed.packages.some((p:Catalog["packages"][number])=>!p||typeof p.version!=="string"||!Number.isSafeInteger(p.size)||p.size<=0||typeof p.revoked!=="boolean"))throw new Error();
        if(!controller.signal.aborted)setCatalog(parsed);
      }
    })().catch(()=>{if(!controller.signal.aborted){setState("error");setStatus(null);setCatalog(null);}});
    return()=>controller.abort();
  },[org,token,refresh]);
  function key(action:string, identity:string){const slot=action+":"+identity;let value=keys.current.get(slot);if(!value){value=crypto.randomUUID();keys.current.set(slot,value);}return value;}
  async function submit(action:"configure"|"catalog"|"package",event:FormEvent){
    event.preventDefault();if(busy||disabled||!org||reason.trim().length<3||reason.trim().length>200)return;
    setBusy(true);setMessage("");
    try {
      let body:BodyInit, path:string, contentType:string, identity:string;
      if(action==="configure") {body=JSON.stringify({catalogPublicKey:catalogKey.trim(),packagePublicKey:packageKey.trim()});path="/configure";contentType="application/json";identity=String(body);}
      else if(action==="catalog") {if(!catalogFile||catalogFile.size>256*1024)throw new Error("invalid_file");const text=await catalogFile.text();const envelope=JSON.parse(text);if(!envelope||typeof envelope.payload!=="string"||typeof envelope.signature!=="string"||Object.keys(envelope).length!==2)throw new Error("invalid_file");body=text;path="/catalog";contentType="application/json";identity=text;}
      else {const item=catalog?.packages.find(p=>p.version===version&&!p.revoked);if(!item||!packageFile||packageFile.size!==item.size||!catalog)throw new Error("invalid_file");body=packageFile;path=`/packages/${encodeURIComponent(version)}?catalogRevision=${catalog.revision}`;contentType="application/octet-stream";let fileId=fileIds.current.get(packageFile);if(!fileId){fileId=crypto.randomUUID();fileIds.current.set(packageFile,fileId);}identity=JSON.stringify([catalog.revision,version,fileId]);}
      const response=await fetch(`/api/v1/administration/updates/${encodeURIComponent(org)}${path}`,{method:"POST",credentials:"same-origin",cache:"no-store",headers:{...auth,"Content-Type":contentType,...auditHeaders(reason.trim()),"Idempotency-Key":key(action,JSON.stringify([org,revision,reason.trim(),identity])),...(action==="configure"?{"If-Match":String(revision)}:{})},body});
      if(!response.ok)throw new Error(`HTTP ${response.status}`);
      const result=await response.json();
      if(action==="configure" && result.configured!==true || action==="catalog" && !["stored","replay"].includes(result.status) || action==="package" && result.status!=="quarantined")throw new Error("invalid_response");
      setMessage(action==="package"?t("Paquet vérifié par le serveur et placé en quarantaine ; aucune livraison n’a été lancée.","Package verified by the server and quarantined; no delivery was started."):t("Opération enregistrée par le serveur.","Operation recorded by the server."));setRefresh(x=>x+1);
    }catch(e){setMessage(t("Opération non confirmée : vérifiez les valeurs et réessayez.","Operation not confirmed: check the values and retry.")+` (${e instanceof Error ? e.message : "error"})`);}finally{setBusy(false);}
  }
  return <section className="panel"><div className="panel-heading"><h2>{t("Catalogue et paquets", "Catalog and packages")}</h2><button type="button" className="secondary" disabled={!org||busy} onClick={()=>setRefresh(x=>x+1)}>{t("Actualiser","Refresh")}</button></div>
    <p className="panel-note">{t("La configuration et les imports sont explicites. L’inventaire des machines et la livraison ne sont pas raccordés.","Configuration and imports are explicit. Machine inventory and delivery are not connected.")}</p>
    <label>{t("Organisation", "Organization")} <select value={org} disabled={busy} onChange={e=>{setOrg(e.target.value);setMessage("");setVersion("");}}><option value="">{t("Choisir", "Choose")}</option>{organizations.filter(o=>/^[A-Za-z0-9_-]{1,64}$/.test(o.id)).map(o=><option key={o.id} value={o.id}>{o.name || o.id}</option>)}</select></label>
    {organizations.length===0&&<p>{t("Créez d’abord une organisation enregistrée.","First create a saved organization.")}</p>}
    {state==="loading"&&<p>{t("Lecture de l’état…","Loading status…")}</p>}{state==="error"&&<p role="alert">{t("État indisponible ou réponse invalide.","Status unavailable or invalid response.")}</p>}
    {message&&<p role="status">{message}</p>}
    {(state==="ready"||state==="unconfigured")&&<><label>{t("Motif de la modification", "Reason for change")} <input value={reason} maxLength={200} onChange={e=>setReason(e.target.value)} /></label>{disabled&&<p>{t("Enregistrez ou rechargez le brouillon avant toute modification.","Save or reload the draft before making changes.")}</p>}</>}
    {state==="unconfigured"&&<form onSubmit={e=>void submit("configure",e)}><h3>{t("Configurer les autorités de mise à jour", "Configure update authorities")}</h3><p>{t("Clés publiques uniquement : SPKI P-256 en base64, sans en-tête PEM. La configuration ne peut pas être remplacée depuis cet écran.","Public keys only: base64 P-256 SPKI without PEM headers. Configuration cannot be replaced from this screen.")}</p><label>{t("Clé publique du catalogue", "Catalog public key")} <input required value={catalogKey} onChange={e=>setCatalogKey(e.target.value)} /></label><label>{t("Clé publique des paquets", "Package public key")} <input required value={packageKey} onChange={e=>setPackageKey(e.target.value)} /></label><button className="primary" disabled={busy||disabled||reason.trim().length<3}>{t("Configurer", "Configure")}</button></form>}
    {state==="ready"&&status&&<><p>{t("Révision du catalogue", "Catalog revision")}: {status.catalogRevision??t("aucune", "none")} {status.catalogStatus === "expired" ? t("(expiré)","(expired)") : ""}</p><form onSubmit={e=>void submit("catalog",e)}><h3>{t("Importer un catalogue signé", "Import a signed catalog")}</h3><label>{t("Fichier d’enveloppe signé", "Signed envelope file")} <input type="file" required accept="application/json,.json" onChange={e=>setCatalogFile(e.target.files?.[0]??null)}/></label><button className="secondary" disabled={busy||disabled||reason.trim().length<3}>{t("Importer le catalogue", "Import catalog")}</button></form>
      {catalog&&<form onSubmit={e=>void submit("package",e)}><h3>{t("Importer un paquet en quarantaine", "Import a package into quarantine")}</h3><label>{t("Version du catalogue", "Catalog version")} <select required value={version} onChange={e=>setVersion(e.target.value)}><option value="">{t("Choisir", "Choose")}</option>{catalog.packages.filter(p=>!p.revoked).map(p=><option key={p.version} value={p.version}>{p.version} · {p.size} {t("octets","bytes")}</option>)}</select></label><label>{t("Fichier du paquet", "Package file")} <input type="file" required onChange={e=>setPackageFile(e.target.files?.[0]??null)}/></label><button className="secondary" disabled={busy||disabled||reason.trim().length<3}>{t("Importer en quarantaine", "Import into quarantine")}</button></form>}
      <h3>{t("Paquets enregistrés", "Stored packages")}</h3>{status.packages.length===0?<p>{t("Aucun paquet enregistré.","No stored packages.")}</p>:<ul>{status.packages.map(p=><li key={p.version}>{p.version} · {p.status} · {p.sha256}</li>)}</ul>}</>}
  </section>;
}
