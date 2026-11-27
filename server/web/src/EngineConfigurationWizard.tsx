import { useEffect, useRef, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { useLanguage } from "./i18n";
import { AutomaticRenewalObservation } from "./AuthorityEngineObservation";
import EngineStartupSettings from "./EngineStartupSettings";
import ServerCertificateRequest from "./ServerCertificateRequest";
import "./EngineConnectionWizard.css";

type Props={organizationId:string;token?:string;disabled:boolean;onClose:(refresh:boolean)=>void;onContinue?:()=>void};
type Fields={bindAddress:string;port:string;controlPort:string;allowedPeers:string;serverCertificatePath:string;pipeName:string;document:string;signature:string;publicKey:string;history:string;trustAnchor:string;checkpoint:string;trustAnchorSha256:string;profileSha256:string};
const initial:Fields={bindAddress:"",port:"",controlPort:"",allowedPeers:"",serverCertificatePath:"",pipeName:"",document:"",signature:"",publicKey:"",history:"",trustAnchor:"",checkpoint:"",trustAnchorSha256:"",profileSha256:""};
type PublishedAuthority={authorityId:string;organizationId:string;publicKeyPath:string;enginePreparationReady:boolean;latestPublication:{revision:number;historyPath:string;documentPath:string;signaturePath:string;profileSha256:string;artifactIntegrityVerified:boolean};independentTrust:{trustPath:string;trustSha256:string;checkpointPath:string;pinsVerified:boolean;chainVerified:boolean}};
const object=(value:unknown):value is Record<string,unknown>=>!!value&&typeof value==="object"&&!Array.isArray(value);
export default function EngineConfigurationWizard({organizationId,token="",disabled,onClose,onContinue}:Props){
 const {t}=useLanguage();const [fields,setFields]=useState<Fields>(initial),[reasonInput,setReason]=useState("");
 const reason=reasonInput.trim()||t("Action depuis l’assistant de configuration du moteur","Action from the engine configuration wizard");
 const [revision,setRevision]=useState<number|null>(null),[busy,setBusy]=useState(false),[notice,setNotice]=useState(""),[error,setError]=useState("");
 const [source,setSource]=useState(""),[validated,setValidated]=useState(false),[installed,setInstalled]=useState(false),[running,setRunning]=useState<boolean|null>(null),[uncertain,setUncertain]=useState(false);
 const [startupVerified,setStartupVerified]=useState(false);
 const [scheduleRenewal,setScheduleRenewal]=useState(true),[renewalResult,setRenewalResult]=useState<"scheduled"|"unconfirmed"|null>(null);
 const [authType,setAuthType]=useState<"certificate"|"directory_broker"|"mixed">("directory_broker");
 const [certificatePort,setCertificatePort]=useState("");
 const [directoryCertificate,setDirectoryCertificate]=useState<"none"|"optional"|"required">("none");
 const [caPath,setCaPath]=useState(""),[crlPath,setCrlPath]=useState("");
 const [authorities,setAuthorities]=useState<PublishedAuthority[]|null>(null),[authorityChoice,setAuthorityChoice]=useState(""),[policyReadError,setPolicyReadError]=useState(""),[expertPolicy,setExpertPolicy]=useState(false);
 const [serverCertificates,setServerCertificates]=useState<{sha256:string;subject:string;issuer:string;notAfter:string}[]|null>(null),[serverCertificateChoice,setServerCertificateChoice]=useState(""),[certificateMessage,setCertificateMessage]=useState(""),[expertCertificate,setExpertCertificate]=useState(false);
 const [certificateRequestOpen,setCertificateRequestOpen]=useState(false);
 const [prepareReplacement,setPrepareReplacement]=useState(false),[replacementId,setReplacementId]=useState("");
 const [indexedCustody,setIndexedCustody]=useState(false),[provider,setProvider]=useState<{identity:string;organizationId:string;authorityId:string;endpoint:string}|null>(null);
 const [custodyFiles,setCustodyFiles]=useState({publicationDirectory:"",serverCaDer:"",serverCrlDer:"",clientCertificateDer:""});
 const [providerChoice,setProviderChoice]=useState("");
 const operation=useRef(crypto.randomUUID());
 async function loadCheckpointProvider(){
  setProvider(null);setProviderChoice("");invalidatePreparation();
  try{const response=await fetch("/api/v1/engine-setup/provision/checkpoint-provider",{credentials:"same-origin",cache:"no-store",headers:token?{Authorization:`Bearer ${token}`}:{}});const data:unknown=await response.json();
   if(!response.ok||!object(data)||data.available!==true||typeof data.identity!=="string"||typeof data.organizationId!=="string"||typeof data.authorityId!=="string"||typeof data.endpoint!=="string")return;
   setProvider({identity:data.identity,organizationId:data.organizationId,authorityId:data.authorityId,endpoint:data.endpoint});
  }catch{setProvider(null);}
 }
 useEffect(()=>{let active=true;void fetch("/api/v1/configuration",{credentials:"same-origin",cache:"no-store",headers:token?{Authorization:`Bearer ${token}`}:{}}).then(async r=>{if(!r.ok)throw new Error();const data:unknown=await r.json();if(!object(data)||!Number.isSafeInteger(data.revision))throw new Error();if(active)setRevision(data.revision as number);}).catch(()=>{if(active)setError(t("Révision de configuration indisponible. Fermez puis rouvrez cet assistant.","Configuration revision unavailable. Close and reopen this wizard."));});return()=>{active=false;};},[organizationId,token]);
 async function refreshInfo(){
  setStartupVerified(false);
  try{
   const response=await fetch("/api/v1/engine-setup/provision/info",{credentials:"same-origin",cache:"no-store",headers:token?{Authorization:`Bearer ${token}`}:{}});
   const data:unknown=await response.json();
   if(!response.ok||!object(data)||data.ok!==true||typeof data.serviceInstalled!=="boolean"||
      data.serviceInstalled&&data.owned!==true)throw new Error();
   setInstalled(data.serviceInstalled===true&&data.owned===true);
   setRunning(data.owned===true?(data.serviceState==="Running"?true:data.serviceState==="Stopped"?false:null):null);
   if(data.owned===true&&typeof data.engineConfigPath==="string")setSource(data.engineConfigPath);
   setUncertain(false);
   const policy=data.policyStatus;
   setNotice(object(policy)&&policy.organization===organizationId&&policy.engineState==="administration_only"&&
     policy.reason==="policy_expired"&&typeof policy.policyRevision==="string"&&/^\d{1,20}$/.test(policy.policyRevision)
    ? t(`Administration seule. La politique révision ${policy.policyRevision} a expiré. Les accès VPN sont fermés.`,
       `Administration only. Policy revision ${policy.policyRevision} has expired. VPN access is closed.`)
    : t("État du service : ","Service state: ")+String(data.serviceState??t("Non vérifiable","Unverifiable")));
  }catch{setUncertain(true);setError(t("État du service non vérifiable. Rechargez avant toute opération.","Service state unverifiable. Reload before any operation."));}
 }
 useEffect(()=>{void refreshInfo();},[organizationId,token]);
 const policyRead=useRef(0);
 function invalidatePreparation(){
  setSource("");setValidated(false);setReplacementId("");
  operation.current=crypto.randomUUID();
 }
 async function loadPolicies(){
  const request=++policyRead.current;
  setPolicyReadError("");
  try {
   const response=await fetch("/api/v1/policy-authoring/state",{
    credentials:"same-origin",cache:"no-store",headers:token?{Authorization:`Bearer ${token}`}:{}
   });
   const data:unknown=await response.json();
   if(!response.ok||!object(data)||!Array.isArray(data.authorities)||data.authorities.length>256)throw new Error();
   const ready:PublishedAuthority[]=[];
   for(const row of data.authorities){
    if(!object(row)||row.organizationId!==organizationId||row.enginePreparationReady!==true)continue;
    const publication=row.latestPublication,trust=row.independentTrust;
    if(typeof row.authorityId!=="string"||typeof row.publicKeyPath!=="string"||!object(publication)||!object(trust)||
       publication.artifactIntegrityVerified!==true||trust.pinsVerified!==true||trust.chainVerified!==true||
       !Number.isSafeInteger(publication.revision)||
       [publication.historyPath,publication.documentPath,publication.signaturePath,publication.profileSha256,
        trust.trustPath,trust.trustSha256,trust.checkpointPath].some(value=>typeof value!=="string"||!value))throw new Error();
    ready.push(row as unknown as PublishedAuthority);
   }
   if(request!==policyRead.current)return;
   setAuthorities(ready);
   setAuthorityChoice(current=>ready.some(row=>row.authorityId===current)?current:ready.length===1?ready[0].authorityId:"");
   if(Array.isArray(data.unavailable)&&data.unavailable.length)
    setPolicyReadError(t("Certaines autorités ne peuvent pas être vérifiées. Elles ne sont pas proposées.","Some authorities cannot be verified and are not offered."));
   return ready;
  }catch{
   if(request!==policyRead.current)return;
   setAuthorities(null);setAuthorityChoice("");
   setPolicyReadError(t("Lecture des politiques indisponible. Aucune politique n’est supposée prête.","Policy reading unavailable. No policy is assumed ready."));
  }
 }
 useEffect(()=>{
  void loadPolicies();
  return ()=>{policyRead.current++;};
 },[organizationId,token]);
 async function initializeProtection(){
  if(disabled||busy||installed||uncertain||revision===null||authorities?.length!==0)return;
  if(!window.confirm(t(
   "Initialiser la protection de cette installation sur ce serveur ? L’accès VPN sera refusé tant que vous n’aurez pas accordé de droits. Pour détecter la restauration d’une ancienne copie du serveur entier, configurez un dépositaire indépendant.",
   "Set up protection for this installation on this server? VPN access will be denied until you grant access. Set up an independent custodian to detect restoration of an older copy of the entire server."
  )))return;
  setBusy(true);setError("");setNotice("");invalidatePreparation();
  try{
   const response=await fetch("/api/v1/engine-setup/initial-protection",{
    method:"POST",credentials:"same-origin",cache:"no-store",
    headers:{"Content-Type":"application/json",...(token?{Authorization:`Bearer ${token}`}:{}),...auditHeaders(reason.trim())},
    body:JSON.stringify({organizationId,expectedConfigurationRevision:revision,confirmLocalCustody:true})
   });
   const data:unknown=await response.json();
   if(!response.ok||!object(data)||data.state!=="ready_for_preparation"||data.engineApplied!==false||typeof data.authorityId!=="string"){
    const code=object(data)?data.error:null;
    throw new Error(code==="initial_protection_requires_hub"
     ?t("Créez d’abord un hub pour cette organisation, puis rouvrez l’assistant.","Create a hub for this organization first, then reopen the wizard.")
     :code==="configuration_revision_changed"
     ?t("La configuration a changé. Rouvrez l’assistant pour utiliser la version actuelle.","The configuration has changed. Reopen the wizard to use the current version.")
     :code==="initial_protection_existing_trust"
     ?t("Une configuration de confiance existe déjà ou le moteur a été préparé. Relisez la configuration existante dans les diagnostics.","A trust configuration already exists or the engine is provisioned. Check the existing configuration in Diagnostics.")
     :t("La protection n’a pas pu être confirmée. Vérifiez les diagnostics du serveur et relisez son état avant de réessayer.","Protection could not be confirmed. Check server diagnostics and reload its state before retrying."));
   }
   const verified=await loadPolicies();
   if(!verified?.some(item=>item.authorityId===data.authorityId))
    throw new Error(t("L’état de la protection n’a pas pu être relu. Relancez la lecture dans les options avancées.","Could not read back protection state. Reload it under advanced options."));
   setNotice(t("Protection initiale vérifiée. Vous pouvez préparer le service VPN.","Initial protection verified. You can prepare the VPN service."));
  }catch(cause){setError(cause instanceof Error?cause.message:t("Résultat inconnu. Relisez l’état du serveur.","Outcome unknown. Reload server state."));}
  finally{setBusy(false);}
 }
 function choosePolicy(id:string){
  setAuthorityChoice(id);invalidatePreparation();
  const row=authorities?.find(item=>item.authorityId===id);
  setFields(current=>({...current,document:row?.latestPublication.documentPath??"",signature:row?.latestPublication.signaturePath??"",
   publicKey:row?.publicKeyPath??"",history:row?.latestPublication.historyPath??"",trustAnchor:row?.independentTrust.trustPath??"",
   checkpoint:row?.independentTrust.checkpointPath??"",trustAnchorSha256:row?.independentTrust.trustSha256??"",
   profileSha256:row?.latestPublication.profileSha256??""}));
 }
 async function loadServerCertificates(){setCertificateMessage("");try{const response=await fetch("/api/v1/engine-setup/server-certificates",{credentials:"same-origin",cache:"no-store",headers:token?{Authorization:`Bearer ${token}`}:{}});const data:unknown=await response.json();if(!response.ok||!object(data)||data.available!==true||!Array.isArray(data.certificates)||data.certificates.length>256||data.certificates.some(row=>!object(row)||typeof row.sha256!=="string"||!/^[0-9a-f]{64}$/.test(row.sha256)||typeof row.subject!=="string"||typeof row.issuer!=="string"||typeof row.notAfter!=="string"||!Number.isFinite(Date.parse(row.notAfter))))throw new Error();setServerCertificates(data.certificates as typeof serverCertificates);}catch{setServerCertificates(null);setCertificateMessage(t("Inventaire des certificats indisponible. Aucun certificat n’est supposé actif.","Certificate inventory unavailable. No certificate is assumed active."));}}
 useEffect(()=>{void loadServerCertificates();},[token]);
 async function chooseServerCertificate(){if(busy||reason.trim().length<3||!serverCertificateChoice)return;setBusy(true);setCertificateMessage("");try{const response=await fetch("/api/v1/engine-setup/server-certificates/select",{method:"POST",credentials:"same-origin",cache:"no-store",headers:{"Content-Type":"application/json",...(token?{Authorization:`Bearer ${token}`}:{ }),...auditHeaders(reason.trim())},body:JSON.stringify({sha256:serverCertificateChoice})});const data:unknown=await response.json();if(!response.ok||!object(data)||data.available!==true||data.sha256!==serverCertificateChoice||typeof data.certificatePath!=="string"||data.activated!==false)throw new Error();update("serverCertificatePath",data.certificatePath);setCertificateMessage(t("Certificat public sélectionné. L’accès à la clé CNG sera vérifié au démarrage et les clients vérifieront la chaîne TLS à la connexion.","Public certificate selected. CNG key access is checked at startup and clients validate the TLS chain when connecting."));}catch{setCertificateMessage(t("Sélection refusée ou résultat non confirmé. Relisez l’inventaire avant de réessayer.","Selection refused or unconfirmed. Reload the inventory before retrying."));}finally{setBusy(false);}}
 async function request(action:string,body:unknown){const response=await fetch(`/api/v1/engine-setup/provision/${action}`,{method:"POST",credentials:"same-origin",cache:"no-store",headers:{"Content-Type":"application/json",...(token?{Authorization:`Bearer ${token}`}:{ }),...(revision!==null?{"If-Match":String(revision)}:{}),...auditHeaders(reason.trim())},body:JSON.stringify(body)});let data:unknown;try{data=await response.json();}catch{setUncertain(true);throw new Error(t("Réponse absente : résultat inconnu. Vérifiez l’état avant de réessayer.","Missing response: outcome unknown. Check the state before retrying."));}if(!response.ok||!object(data)||data.ok!==true){const detail=object(data)&&typeof data.reason==="string"?data.reason:object(data)&&typeof data.error==="string"?data.error:"request_refused";throw new Error(`${t("Opération refusée","Operation refused")} (HTTP ${response.status}) — ${detail}`);}return data;}
 function update(key:keyof Fields,value:string){
  setFields(current=>({...current,[key]:value}));
  invalidatePreparation();
 }
 const managedProtection=expertPolicy||indexedCustody||prepareReplacement||authorities===null||authorities.length>1?null:
  authorities.length===0?"initial_local":"existing";
 async function prepare(event:FormEvent){
  event.preventDefault();
  if(disabled||busy||revision===null||uncertain||installed&&!prepareReplacement||
     prepareReplacement&&(!installed||authType!=="directory_broker"||directoryCertificate!=="none"||expertPolicy||!authorityChoice)||
     indexedCustody&&(expertPolicy||prepareReplacement||!provider||providerChoice!==provider.identity||provider.organizationId!==organizationId||provider.authorityId!==authorityChoice))return;
  const startImmediately=!prepareReplacement&&(event.nativeEvent as SubmitEvent).submitter?.getAttribute("value")!=="prepare";
  const managed=startImmediately?managedProtection:null;
  const requestRenewal=!!managed&&scheduleRenewal;
  const installationConfirmation=managed==="initial_local"?t(
   "Initialiser la protection sur ce serveur, installer le service VPN et ouvrir les ports sélectionnés ? Les accès VPN restent fermés tant que vous n’avez accordé aucun droit. Pour une protection contre la restauration du serveur entier, utilisez un dépositaire indépendant.",
   "Set up protection on this server, install the VPN service and open the selected ports? VPN access stays closed until you grant access. To protect against rollback of the entire server, use an independent custodian."):
   t("Installer le service VPN et ouvrir les ports d’écoute sélectionnés ?","Install the VPN service and open the selected listening ports?");
  const renewalConsent=requestRenewal?" "+t("Le serveur renouvellera automatiquement les accès et pourra les rétablir après une expiration. Il vérifiera les droits et pourra redémarrer le service VPN.",
   "The server will renew access automatically and may restore it after expiry. It will validate permissions and may restart the VPN service."):"";
  if(startImmediately&&!window.confirm(installationConfirmation+renewalConsent))return;
  setBusy(true);setError("");setNotice("");setRenewalResult(null);
  try {
   const selected=authorities?.find(row=>row.authorityId===authorityChoice);
   const {document,signature,publicKey,history,trustAnchor,checkpoint,trustAnchorSha256,profileSha256}=fields;
   const policy=managed?null:expertPolicy?{document,signature,publicKey,history,trustAnchor,checkpoint,trustAnchorSha256,profileSha256}:
    selected ? {
     document:selected.latestPublication.documentPath,
     signature:selected.latestPublication.signaturePath,
     publicKey:selected.publicKeyPath,
     history:selected.latestPublication.historyPath,
     trustAnchor:selected.independentTrust.trustPath,
     checkpoint:selected.independentTrust.checkpointPath,
     trustAnchorSha256:selected.independentTrust.trustSha256,
     profileSha256:selected.latestPublication.profileSha256
    } : null;
   if(!managed&&!policy)throw new Error(t("Publication indisponible. Rechargez les publications.","Publication unavailable. Reload publications."));
   if(managed==="initial_local")setNotice(t("Initialisation de la protection du serveur…","Setting up server protection…"));
   const data=await request("prepare",{
    operationId:operation.current,organizationId,bindAddress:fields.bindAddress.trim(),port:Number(fields.port),
    controlPort:fields.controlPort.trim()?Number(fields.controlPort):null,
    allowedPeers:fields.allowedPeers.split(/[,\n]/).map(value=>value.trim()).filter(Boolean),
    serverCertificatePath:fields.serverCertificatePath.trim(),pipeName:fields.pipeName.trim()||null,reason:reason.trim(),
    clientPki:authType==="certificate"||authType==="mixed"||directoryCertificate!=="none"?{caPath,baseCrlPath:crlPath}:null,
    ...(authType!=="certificate"&&directoryCertificate==="optional"?{optionalDirectoryClientCertificate:true}:{}),
    authenticationType:authType,certificatePort:authType==="mixed"?Number(certificatePort):null,
    ...(managed?{managedProtection:managed}:{policy,authorityId:expertPolicy?null:authorityChoice}),
    ...(indexedCustody?{indexedCustody:{providerIdentity:providerChoice,...custodyFiles}}:{})
   });
   if(typeof data.engineConfigPath!=="string"||data.serviceInstalled!==false)
    throw new Error(t("Réponse de préparation incompatible.","Incompatible preparation response."));
   if(prepareReplacement){
    setReplacementId(operation.current);
    setNotice(t("Configuration de reprise préparée. L’écoute actuelle continue de fonctionner.",
     "Replacement configuration prepared. The current listener continues running."));
   }else{
    setSource(data.engineConfigPath);
    if(!startImmediately){
     setNotice(t("Configuration préparée. Le service n’est ni installé ni démarré.","Configuration prepared. The service is neither installed nor started."));
     return;
    }
    setNotice(t("Configuration préparée. Installation et démarrage du service VPN…","Configuration prepared. Installing and starting the VPN service…"));
    const result=await request("install",{engineConfigPath:data.engineConfigPath,reason:reason.trim(),organizationId,startImmediately:true,
     ...(requestRenewal?{acceptAutomaticRenewalRestart:true,recoverAfterExpiry:true}:{})});
    if(typeof result.engineVerified!=="boolean"||typeof result.serviceState!=="string"){
     setUncertain(true);
     throw new Error(t("Résultat d’installation non confirmé. Relisez l’état du service.","Installation outcome unconfirmed. Read the service state again."));
    }
    setInstalled(true);
    setRunning(result.serviceState==="Running"?true:result.serviceState==="Stopped"?false:null);
    setUncertain(result.serviceState!=="Running"&&result.serviceState!=="Stopped");
    if(requestRenewal)setRenewalResult(result.engineVerified&&result.serviceState==="Running"&&result.renewalState==="scheduled"?"scheduled":"unconfirmed");
    if(result.serviceState==="Running"&&result.engineVerified){
     setStartupVerified(true);
     setNotice(t("Moteur VPN prêt. Les écoutes demandées et la configuration chargée ont été confirmées.","VPN engine ready. The requested listeners and loaded configuration were confirmed."));
    }else{
     setNotice("");
     setError(result.serviceState==="Stopped"?t("Le service est installé et arrêté. Consultez les diagnostics avant de le démarrer.","The service is installed and stopped. Check Diagnostics before starting it."):
      t("Le service est installé. L’ouverture des écoutes VPN n’a pas été confirmée. Vérifiez l’état du service et les diagnostics.","The service is installed. VPN listeners have yet to be confirmed. Check the service state and Diagnostics."));
    }
   }
  }catch(error){
   if(error instanceof TypeError)setUncertain(true);
   setNotice("");
   const message=error instanceof Error?error.message:"";
   setError(message.includes("initial_protection_requires_hub")?t("Créez d’abord un hub pour cette organisation, puis rouvrez l’assistant.","Create a hub for this organization first, then reopen the wizard."):
    message.includes("setup_protection_indexed_required")?t("Cette installation utilise une protection indépendante. Sélectionnez son dépositaire dans les options avancées.","This installation uses independent protection. Select its custodian under advanced options."):
    message.includes("setup_protection_selection_required")||message.includes("initial_protection_existing_trust")?t("Une protection existante ou plusieurs choix ont été détectés. Relisez l’état de la protection dans les options avancées.","Existing protection or multiple options were detected. Reload protection status under advanced options."):
    message.includes("configuration_revision_changed")||message.includes("configuration_revision_conflict")?t("La configuration a changé. Rouvrez l’assistant pour travailler sur sa version actuelle.","The configuration has changed. Reopen the wizard to use the current version."):
    message.includes("checkpoint_provider_or_material_unverified")?t("Le dépositaire ou les fichiers sélectionnés n’ont pas pu être vérifiés. Relisez le dépositaire, contrôlez ses certificats et son point de contrôle, puis réessayez.","The custodian or selected files could not be verified. Reload the custodian, check its certificates and checkpoint, then retry."):
    message.includes("initial_protection_unavailable")?t("La protection du serveur n’a pas pu être confirmée. Consultez les diagnostics puis réessayez.","Server protection could not be confirmed. Check Diagnostics and try again."):
    message||t("Préparation indisponible.","Preparation unavailable."));
  }finally{setBusy(false);}
 }
 async function restart(){
  if(disabled||busy||uncertain||!installed||running!==true)return;
  if(!window.confirm(t("Redémarrer le moteur VPN ? Les sessions actives seront interrompues.",
   "Restart the VPN engine? Active sessions will be interrupted.")))return;
  setBusy(true);setStartupVerified(false);setError("");setNotice(t("Redémarrage du moteur en cours…","Restarting the engine…"));
  try{
   const outcome=await request("restart",{organizationId,reason});
   setRunning(outcome.serviceState==="Running"?true:outcome.serviceState==="Stopped"?false:null);
   if(outcome.restarted===true&&outcome.configurationPreserved===true&&outcome.engineVerified===true&&outcome.serviceState==="Running"){
    setStartupVerified(true);
    setNotice(t("Moteur redémarré. Sa configuration, la politique et les écoutes VPN ont été vérifiées.",
     "Engine restarted. Its configuration, policy and VPN listeners were verified."));
   }else{
    setUncertain(true);
    setNotice("");
    setError(outcome.serviceState==="Running"?
     t("Le service est en cours d’exécution. La reprise de la configuration et des écoutes reste à vérifier. Consultez les diagnostics.",
      "The service is running. Configuration and listener recovery still need verification. Check Diagnostics."):
     outcome.serviceState==="Stopped"?
      t("Le moteur est arrêté. Consultez les diagnostics avant de le démarrer.","The engine is stopped. Check Diagnostics before starting it."):
      t("Résultat du redémarrage inconnu. Relisez l’état du service et consultez les diagnostics.",
       "Restart outcome unknown. Read the service state again and check Diagnostics."));
   }
  }catch(error){
   const message=error instanceof Error?error.message:"";
   if(error instanceof TypeError)setUncertain(true);
   setNotice("");
   setError(message.includes("engine_restart_requires_standalone")?
    t("Utilisez les commandes de haute disponibilité pour gérer ce serveur.","Use the high availability controls to manage this server."):
    message.includes("engine_restart_package_changed")||message.includes("package_broker_identity_changed")?
     t("Les fichiers installés ne correspondent pas à la configuration du moteur. Vérifiez les mises à jour et les diagnostics.",
      "The installed files differ from the engine configuration. Check Updates and Diagnostics."):
    message.includes("confirmed_rights_application_pending")||message.includes("indexed_policy_change_pending")||
      message.includes("policy_transition_recovery_required")||message.includes("operation_in_progress")?
     t("Une opération est en cours ou demande une reprise. Consultez son état avant de redémarrer.",
      "An operation is in progress or requires recovery. Check its status before restarting."):
    message.includes("invalid_engine_restart_scope")?
     t("Sélectionnez l’organisation servie par ce moteur pour pouvoir le redémarrer.",
      "Select the organization served by this engine to restart it."):
    t("Le redémarrage reste à confirmer. Relisez l’état du service et consultez les diagnostics.",
     "Restart is unconfirmed. Read the service state again and check Diagnostics."));
  }finally{setBusy(false);}
 }
 async function act(action:"validate"|"install"|"start"|"stop"|"rollback"){
  if(disabled||busy||!reason.trim()||uncertain)return;
  if(action!=="validate"&&!window.confirm(t(`Confirmer l’action « ${action} » sur le service moteur de cette installation ? Aucun objet métier ne sera créé.`,`Confirm '${action}' on this installation’s engine service? No business object will be created.`)))return;
  if(action!=="validate")setStartupVerified(false);
  setBusy(true);setError("");setNotice("");try{const data=await request(action,{engineConfigPath:source||null,reason:reason.trim()});if(action==="validate"){setValidated(true);setNotice(t("Précontrôles acceptés. La clé CNG, les journaux et les écouteurs ne sont réellement ouverts qu’au démarrage.","Preflight accepted. The CNG key, journals and listeners are actually opened only at startup."));}else if(action==="install"){if(data.serviceState!=="Stopped")throw new Error(t("Installation non confirmée.","Installation not confirmed."));setInstalled(true);setRunning(false);setNotice(t("Service moteur installé et arrêté. Son démarrage reste une action séparée.","Engine service installed and stopped. Starting it remains a separate action."));}else if(action==="start"){setRunning(data.serviceState==="Running"?true:null);setNotice(t("État du service retourné : ","Returned service state: ")+String(data.serviceState)+t(". Cela ne prouve pas une connexion VPN ni du trafic.",". This does not prove a VPN connection or traffic."));}else if(action==="stop"){setRunning(false);setNotice(t("Arrêt du service confirmé.","Service stop confirmed."));}else{setInstalled(false);setRunning(null);setValidated(false);setNotice(t("Service créé par ce parcours retiré. Les journaux et politiques existants sont préservés.","Service created by this workflow removed. Existing journals and policies are preserved."));}}catch(e){if(e instanceof TypeError)setUncertain(true);setError(e instanceof Error?e.message:t("Résultat inconnu.","Unknown outcome."));}finally{setBusy(false);}
 }
 const canPrepare=revision!==null&&reason.trim().length>=3&&!!fields.serverCertificatePath&&
  (!indexedCustody||!!provider&&providerChoice===provider.identity&&provider.organizationId===organizationId&&provider.authorityId===authorityChoice);
 const hasExplicitProtection=expertPolicy||!!authorityChoice;
 const field=(key:keyof Fields,fr:string,en:string,kind="text",required=true)=><label key={key}>{t(fr,en)}<input type={kind} value={fields[key]} required={required} maxLength={key.endsWith("Sha256")?64:1024} min={kind==="number"?1:undefined} max={kind==="number"?65535:undefined} onChange={e=>update(key,e.target.value)}/></label>;
 return <div className="ecw-overlay"><div className="ecw-dialog engine-configuration-dialog" role="dialog" aria-modal="true" aria-labelledby="engine-configuration-title"><header><div><h3 id="engine-configuration-title">{t("Configurer et installer le moteur VPN","Configure and install the VPN engine")}</h3><p>{t("Choix explicites de l’administrateur ; aucun hub, utilisateur, certificat ou droit créé automatiquement.","Explicit administrator choices; no hub, user, certificate or permission is created automatically.")}</p></div><button type="button" className="secondary" disabled={busy} onClick={()=>{if(!source&&Object.values(fields).some(Boolean)&&!window.confirm(t("Abandonner ce formulaire ?","Discard this form?")))return;onClose(installed);}}>{t("Fermer","Close")}</button></header>
 <p>{t("Les clients choisissent L2 ou L3. Leurs accès sont gérés dans chaque hub. Un compte avec mot de passe peut se connecter sans certificat client.","Clients choose L2 or L3. Manage their access in each hub. A password account can connect without a client certificate.")}</p>
 {error&&<p role="alert" className="ecw-error">{error}</p>}{notice&&<p role="status">{notice}</p>}
 {onContinue&&startupVerified&&running===true&&!uncertain&&<div className="ecw-actions">
  <button type="button" className="primary" disabled={disabled||busy} onClick={onContinue}>{t("Continuer vers le réseau du hub","Continue to the hub network")}</button>
 </div>}
 {renewalResult==="scheduled"&&<p role="status">{t("Renouvellement automatique programmé.","Automatic renewal scheduled.")}</p>}
 {renewalResult==="unconfirmed"&&<p role="alert">{t("La programmation du renouvellement reste à vérifier dans l’état du service.","Check the service status to confirm automatic renewal.")}</p>}
 <details><summary>{t("Motif de journalisation facultatif","Optional audit reason")}</summary>
  <label>{t("Motif de l’opération","Operation reason")}<input value={reasonInput} onChange={e=>{setReason(e.target.value);invalidatePreparation();}} disabled={busy} minLength={3} maxLength={200}/></label>
 </details>
 {installed&&<label className="ecw-check"><input type="checkbox" checked={prepareReplacement} disabled={disabled||busy||uncertain} onChange={e=>{setPrepareReplacement(e.target.checked);setReplacementId("");operation.current=crypto.randomUUID();if(e.target.checked){setAuthType("directory_broker");setDirectoryCertificate("none");setExpertPolicy(false);setIndexedCustody(false);setProviderChoice("");}}}/>{t("Préparer une reprise AD pour une autre organisation","Prepare an AD rebind for another organization")}</label>}
 {replacementId&&<p role="status">{t("Identifiant à utiliser dans Politiques signées","ID to use in Signed policies")} <code>{replacementId}</code></p>}
 <form onSubmit={prepare}><fieldset disabled={disabled||busy||installed&&!prepareReplacement||uncertain}>
 <label>{t("Authentification des clients VPN","VPN client authentication")}<select disabled={prepareReplacement} value={authType} onChange={e=>{setAuthType(e.target.value as typeof authType);setDirectoryCertificate("none");invalidatePreparation();}}><option value="certificate">{t("Certificat client — TLS mutuel (mTLS)","Client certificate — mutual TLS (mTLS)")}</option><option value="directory_broker">{t("Compte du hub ou Active Directory","Hub account or Active Directory")}</option><option value="mixed">{t("Comptes et certificats seuls sur deux écoutes TLS", "Accounts and certificate-only connections on two TLS listeners")}</option></select></label>
 <h4>{t("1. Point d’entrée TLS et contrôle","1. TLS endpoint and control")}</h4>
 {field("bindAddress","Adresse IP d’écoute VPN","VPN listen IP address")}{field("port","Port TLS/TCP VPN","VPN TLS/TCP port","number")}
 <label>{t("Adresses clientes admises par le filtre réseau — facultatif","Client addresses allowed by network filter — optional")}<textarea value={fields.allowedPeers} rows={2} onChange={e=>update("allowedPeers",e.target.value)}/><small>{t("Vide : toute adresse source, avec authentification et politique signée toujours obligatoires.","Empty: any source address, with authentication and signed policy still required.")}</small></label>
 <h4>{t("2. Identité du serveur TLS","2. TLS server identity")}</h4>
 {certificateMessage&&<p role="status">{certificateMessage}</p>}
 <label className="ecw-check"><input type="checkbox" checked={expertCertificate} onChange={e=>{setExpertCertificate(e.target.checked);setServerCertificateChoice("");setCertificateMessage("");update("serverCertificatePath","");}}/>{t("Fichier public existant — mode expert","Existing public file — expert mode")}</label>
 {expertCertificate?field("serverCertificatePath","Certificat public serveur DER/CER — chemin sur le serveur","Server public DER/CER certificate — path on server"):<><label>{t("Certificat existant dans le magasin machine","Existing machine-store certificate")}<select value={serverCertificateChoice} onChange={e=>{setServerCertificateChoice(e.target.value);setCertificateMessage("");update("serverCertificatePath","");}}><option value="">{serverCertificates===null?t("Inventaire indisponible","Inventory unavailable"):serverCertificates.length===0?t("Aucun certificat serveur candidat","No candidate server certificate"):t("Choisir un certificat","Choose a certificate")}</option>{serverCertificates?.map(cert=><option key={cert.sha256} value={cert.sha256}>{cert.subject} · {cert.issuer} · {new Date(cert.notAfter).toLocaleDateString()}</option>)}</select></label><button type="button" className="secondary" disabled={!serverCertificateChoice||reason.trim().length<3} onClick={()=>void chooseServerCertificate()}>{t("Sélectionner ce certificat public","Select this public certificate")}</button>{fields.serverCertificatePath&&<p>{t("Certificat public sélectionné pour la préparation","Public certificate selected for preparation")}</p>}</>}
 <button type="button" className="secondary" onClick={()=>void loadServerCertificates()}>{t("Relire les certificats présents","Reload present certificates")}</button>
 {!expertCertificate&&<details onToggle={event=>setCertificateRequestOpen(event.currentTarget.open)}>
  <summary>{t("Demander un certificat serveur","Request a server certificate")}</summary>
  {certificateRequestOpen&&<ServerCertificateRequest token={token} disabled={disabled||busy} reason={reason} onBusy={setBusy}
   onSelected={async (certificatePath,sha256)=>{await loadServerCertificates();setServerCertificateChoice(sha256);update("serverCertificatePath",certificatePath);
    setCertificateMessage(t("Certificat installé et sélectionné pour le moteur VPN.","Certificate installed and selected for the VPN engine."));}}/>}
 </details>}
 {authType!=="certificate"&&<label>{t("Certificat client sur l’écoute des comptes","Client certificates on the account listener")}
 <select disabled={prepareReplacement} value={directoryCertificate} onChange={e=>{setDirectoryCertificate(e.target.value as typeof directoryCertificate);invalidatePreparation();}}>
 <option value="none">{t("Connexion des comptes sans certificat client","Account connections without client certificates")}</option>
 <option value="optional">{t("Selon le type d’authentification du compte","According to the account authentication type")}</option>
 {authType==="directory_broker"&&<option value="required">{t("Exiger un certificat pour chaque connexion","Require a certificate on every connection")}</option>}
 </select></label>}
 {authType==="mixed"&&<label>{t("Port TLS pour les certificats clients", "TLS port for client certificates")}<input type="number" required min={1} max={65535}
 value={certificatePort} onChange={e=>{setCertificatePort(e.target.value);setSource("");setValidated(false);operation.current=crypto.randomUUID();}}/></label>}
 {(authType==="certificate"||authType==="mixed"||directoryCertificate!=="none")&&<><label>{t("Certificat public de l’autorité cliente DER","Client authority public DER certificate")}<input required value={caPath} onChange={e=>{setCaPath(e.target.value);setSource("");setValidated(false);operation.current=crypto.randomUUID();}}/></label><label>{t("Liste de révocation cliente DER","Client DER revocation list")}<input required value={crlPath} onChange={e=>{setCrlPath(e.target.value);setSource("");setValidated(false);operation.current=crypto.randomUUID();}}/></label></>}
 <h4>{t("3. Protection des accès VPN","3. VPN access protection")}</h4>
 {policyReadError&&<p role="alert">{policyReadError}</p>}
 {!installed&&managedProtection==="initial_local"&&<p>{t("La protection du serveur sera créée pendant l’installation.","Server protection will be set up during installation.")}</p>}
 {!expertPolicy&&!indexedCustody&&authorities?.length===1&&<p role="status">{t("Protection vérifiée pour cette organisation.","Verified protection for this organization.")}</p>}
 <details open={expertPolicy||authorities!==null&&authorities.length>1||undefined}><summary>{t("Protection existante et options avancées","Existing protection and advanced options")}</summary>
 {!expertPolicy&&!indexedCustody&&authorities?.length===0&&!installed&&<button type="button" className="secondary" disabled={revision===null} onClick={()=>void initializeProtection()}>{t("Initialiser la protection du serveur","Set up server protection")}</button>}
 <label className="ecw-check"><input type="checkbox" disabled={prepareReplacement} checked={expertPolicy} onChange={e=>{setExpertPolicy(e.target.checked);if(e.target.checked){setIndexedCustody(false);setProviderChoice("");}setValidated(false);setSource("");operation.current=crypto.randomUUID();}}/>{t("Utiliser des fichiers existants — mode expert","Use existing files — expert mode")}</label>
 {expertPolicy?<>{field("document","Document de politique signé","Signed policy document")}{field("signature","Signature de politique","Policy signature")}{field("publicKey","Clé publique de vérification","Public verification key")}{field("history","Historique signé de l’autorité","Signed authority history")}{field("trustAnchor","Ancrage public de l’autorité","Public authority trust anchor")}{field("checkpoint","Point de contrôle anti-rejeu","Replay checkpoint")}{field("trustAnchorSha256","Empreinte SHA-256 approuvée de l’ancrage","Approved trust anchor SHA-256")}{field("profileSha256","Empreinte SHA-256 approuvée du profil d’autorisation","Approved authorization profile SHA-256")}</>:<label>{t("Politique publiée et vérifiée","Published and verified policy")}<select required={!managedProtection} value={authorityChoice} onChange={e=>choosePolicy(e.target.value)}><option value="">{authorities===null?t("État indisponible","State unavailable"):authorities.length===0?t("Aucune publication prête pour le moteur","No publication ready for the engine"):t("Choisir une publication","Choose a publication")}</option>{authorities?.map(row=><option key={row.authorityId} value={row.authorityId}>{row.authorityId} · {t("révision","revision")} {row.latestPublication.revision}</option>)}</select></label>}
 <button type="button" className="secondary" onClick={()=>{invalidatePreparation();void loadPolicies();}}>{t("Relire les publications","Reload publications")}</button>
 <details><summary>{t("Protection indépendante au démarrage","Independent startup protection")}</summary>
 <label className="ecw-check"><input type="checkbox" checked={indexedCustody} disabled={prepareReplacement||expertPolicy} onChange={e=>{setIndexedCustody(e.target.checked);setProviderChoice("");invalidatePreparation();if(e.target.checked)void loadCheckpointProvider();}}/>{t("Utiliser le dépositaire configuré et les publications indexées","Use the configured custodian and indexed publications")}</label>
 {indexedCustody&&<>
 <p>{t("Choisissez le dépositaire existant et ses fichiers publics. Sa disponibilité et le point de contrôle seront vérifiés pendant la préparation.","Choose the existing custodian and its public files. Its availability and checkpoint are checked during preparation.")}</p>
 <label>{t("Dépositaire existant","Existing custodian")}<select required value={providerChoice} onChange={e=>{setProviderChoice(e.target.value);invalidatePreparation();}}><option value="">{t("Choisir un dépositaire","Choose a custodian")}</option>{provider&&provider.organizationId===organizationId&&provider.authorityId===authorityChoice&&<option value={provider.identity}>{provider.endpoint}</option>}</select></label>
 <button type="button" className="secondary" onClick={()=>void loadCheckpointProvider()}>{t("Relire le dépositaire","Reload custodian")}</button>
 {([ ["publicationDirectory","Répertoire des publications indexées","Indexed publication directory"],["serverCaDer","Certificat public de l’autorité du dépositaire DER","Custodian CA public certificate DER"],["serverCrlDer","Liste de révocation du dépositaire DER","Custodian revocation list DER"],["clientCertificateDer","Certificat public client du dépositaire DER","Custodian client public certificate DER"] ] as const).map(([key,fr,en])=><label key={key}>{t(fr,en)}<input required maxLength={1024} value={custodyFiles[key]} onChange={e=>{setCustodyFiles(current=>({...current,[key]:e.target.value}));invalidatePreparation();}}/></label>)}
 </>}
 </details>
 </details>
 <h4>{t("4. Authentification et préparation","4. Authentication and preparation")}</h4><details><summary>{t("Paramètres de communication avancés","Advanced communication settings")}</summary>{field("controlPort","Port de contrôle local — facultatif","Local control port — optional","number",false)}{authType!=="certificate"&&field("pipeName","Nom du canal Windows local — facultatif","Local Windows pipe name — optional","text",false)}</details>
 {managedProtection&&!installed&&<label className="ecw-check"><input type="checkbox" checked={scheduleRenewal} onChange={event=>setScheduleRenewal(event.target.checked)}/>{t("Programmer le renouvellement automatique des protections d’accès","Schedule automatic renewal of access protection")}</label>}
 <button className="primary" type="submit" disabled={!canPrepare||!managedProtection&&!hasExplicitProtection}>{prepareReplacement?t("Préparer la reprise AD","Prepare AD recovery"):t("Installer et démarrer le moteur VPN","Install and start VPN engine")}</button>
 {!prepareReplacement&&<details><summary>{t("Installation manuelle avancée","Advanced manual installation")}</summary>
  <button className="secondary" type="submit" value="prepare" disabled={!canPrepare||!hasExplicitProtection}>{t("Préparer et enregistrer cette configuration","Prepare and save this configuration")}</button>
 </details>}
 </fieldset></form>
 <section><button type="button" className="secondary" disabled={busy} onClick={()=>void refreshInfo()}>{t("Relire l’état réel du service","Read actual service state")}</button><h4>{t("Service VPN","VPN service")}</h4>
 {installed&&running===true&&<button type="button" className="secondary" disabled={disabled||busy||uncertain} onClick={()=>void restart()}>{t("Redémarrer le moteur","Restart engine")}</button>}
 {installed&&<EngineStartupSettings organizationId={organizationId} token={token} reason={reason}
  disabled={disabled||busy||uncertain} running={running===true}/>}
 <details><summary>{t("Configuration existante — mode avancé","Existing configuration — advanced mode")}</summary><label>{t("Chemin de configuration commerciale existante","Existing commercial configuration path")}<input value={source} disabled={busy||installed} onChange={e=>{setSource(e.target.value);setValidated(false);}}/></label></details>
 <details><summary>{t("Actions manuelles sur le service","Manual service actions")}</summary>
 <div className="ecw-actions"><button className="secondary" disabled={disabled||busy||!source||!reason.trim()||uncertain} onClick={()=>void act("validate")}>{t("Vérifier la préparation","Check preparation")}</button><button className="primary" disabled={disabled||busy||!validated||installed||uncertain} onClick={()=>void act("install")}>{t("Installer le service arrêté","Install stopped service")}</button><button className="secondary" disabled={disabled||busy||!installed||running!==false||uncertain} onClick={()=>void act("start")}>{t("Démarrer le moteur","Start engine")}</button><button className="secondary" disabled={disabled||busy||!installed||running!==true||uncertain} onClick={()=>void act("stop")}>{t("Arrêter le moteur","Stop engine")}</button><button className="secondary" disabled={disabled||busy||!installed||running!==false||uncertain} onClick={()=>void act("rollback")}>{t("Retirer le service créé","Remove created service")}</button></div>
 </details>
 {uncertain&&<p>{t("Résultat incertain : fermez cet assistant et vérifiez les journaux et l’état du service avant toute nouvelle opération.","Uncertain outcome: close this wizard and check logs and service state before another operation.")}</p>}
 </section>
 {installed&&<AutomaticRenewalObservation organizationId={organizationId} token={token} disabled={disabled||busy||uncertain}/>}
 </div></div>;
}
