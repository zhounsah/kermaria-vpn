import { useEffect, useRef, useState, type FormEvent } from "react";
import { useLanguage } from "./i18n";
import AuthorityTrustRegistration from "./AuthorityTrustRegistration";
import { isLocalPasswordSubject } from "./passwordSubject";
import PolicyTransitionPanel from "./PolicyTransitionPanel";
import AuthorityEngineObservation from "./AuthorityEngineObservation";
import AuthorityPublicationAudit from "./AuthorityPublicationAudit";
import { applyPublishedPolicy, readTransitionRecovery, type PublishedPolicyTarget } from "./policyTransition";
import LocalRightsPublicationReview, { localRightsPreview, type LocalRightsPreview } from "./LocalRightsPublicationReview";
import LocalRightsBindingEditor, { newLocalBindingRequest, type NewLocalBindingDraft } from "./LocalRightsBindingEditor";
import type { LocalAccount, LocalHubScope } from "./localHubAccountApi";
import { MAX_POLICY_MINUTES, certificateBytes, certificateFingerprint, createApprovalValidity, inspectReplacementCertificate, prepareNextPolicy, replaceClientCertificate, validPolicyMinutes, type CertificateDer, type ReplacementCertificate } from "./authorityPolicy";
import { editIpsecGrant, readTunnelDrafts, type IpsecGrant, type IpsecPolicyEdit, type TunnelSnapshot } from "./siteToSiteApi";

type Policy={version:number;labOnly:boolean;organizationId:string;revision:number;issuedAt:number;expiresAt:number;maxSessions:number;queueCapacity:number;bindings:{certificateDer:CertificateDer;hubId:string;portId:number;vlanId:number;sourceMac:number[]}[];subjectBindings:{subjectSid:string;hubId:string;portId:number}[];rules:unknown[];revokedSubjects:string[];router:{clientNetworks:{certificateSha256:string}[];[key:string]:unknown}|null;certificateModeGrants?:unknown[];ipsecTunnels?:IpsecGrant[];localAccountFreshness?:{hubId:string;maxStaleSeconds:number}[];[key:string]:unknown};
export type Authority={authorityId:string;organizationId:string;issuerPath:string;publicKeyPath:string;publicKeySha256:string|null;trustState:string;latestPublication:{historyPath:string;revision:number;expiresAt:number;policy:Policy|null;policyAvailable:boolean;profileSha256:string;policySha256:string;chainVerified:boolean}|null;independentTrust:{trustPath:string;trustSha256:string;checkpoint:{revision:number;publicationSha256:string};publicKeySha256:string;pinsVerified:boolean;chainVerified:boolean;indexed?:boolean;expired?:boolean;excludedAuthoritySha256?:string[];requiredRevokedSubjects?:string[]}|null};
type Target={label:string;sha256:string;kind:"certificate"|"directory";hubId?:string;portId?:number;mac?:string;modes?:string[]};
type Action="renew"|"revoke"|"replace_certificate"|"recover"|"ipsec"|"freshness";
type ActionSelection = Action | "local_rights";
type Review={request:unknown;confirmationSha256:string;summary:string;policySha256:string;revision:number;ipsecEdit?:IpsecPolicyEdit};
export type IpsecPolicyScope = { organizationId: string; tunnelId?: string };
const hex=(x:unknown):x is string=>typeof x==="string"&&/^[a-f0-9]{64}$/.test(x);
export function advancePublicationAvailable(value:unknown):boolean{
 if(!value||typeof value!=="object")return false;const state=value as Record<string,unknown>;
 return state.advanceAvailable===true&&state.advanceAppliesEngine===false&&state.engineTransitionRequiresReview===true;
}
async function digest(bytes:Uint8Array):Promise<string>{return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new Uint8Array(bytes).buffer)),b=>b.toString(16).padStart(2,"0")).join("");}
async function targets(p:Policy):Promise<Target[]>{
 const out:Target[]=[];const encoder=new TextEncoder();
 for(const b of p.bindings){const sha256=await certificateFingerprint(b.certificateDer);const grants=p.certificateModeGrants?.filter((g:any)=>g?.hubId===b.hubId&&g?.certificateSha256===sha256) as {allowedModes?:string[]}[]|undefined;out.push({label:`Certificat · ${b.hubId} · port ${b.portId}`,sha256,kind:"certificate",hubId:b.hubId,portId:b.portId,mac:Array.isArray(b.sourceMac)?b.sourceMac.map(x=>x.toString(16).padStart(2,"0")).join(":"):"",modes:grants?.length===1&&Array.isArray(grants[0].allowedModes)?grants[0].allowedModes:[]});}
 for(const b of p.subjectBindings){
  const local=isLocalPasswordSubject(b.subjectSid);
  const org=encoder.encode(p.organizationId),sid=encoder.encode(b.subjectSid);
  const tag=encoder.encode(local?"KERMARIA-LOCAL-SUBJECT-V1\0":"KERMARIA-AD-SUBJECT-V1\0");
  const bytes=new Uint8Array(tag.length+4+org.length+sid.length),view=new DataView(bytes.buffer);
  bytes.set(tag);view.setUint16(tag.length,org.length);bytes.set(org,tag.length+2);
  view.setUint16(tag.length+2+org.length,sid.length);bytes.set(sid,tag.length+4+org.length);
  out.push({label:`${local?"Local":"AD"} ${b.subjectSid} · ${b.hubId} · port ${b.portId}`,sha256:await digest(bytes),kind:"directory"});
 }
 return out;
}
export function freshnessHubs(policy: Policy, configuredHubs: { id: string; organizationId: string }[]): string[] {
 const configured = configuredHubs.filter(hub => hub.organizationId === policy.organizationId).map(hub => hub.id);
 const bound = [...policy.bindings, ...policy.subjectBindings].map(binding => binding.hubId);
 return [...new Set([...configured, ...bound].filter(id => typeof id === "string" && id.length > 0))];
}
type FreshnessEdit={hubId:string;maxStaleSeconds:number};
export async function buildAdvanceReview(input:{current:Authority;action:Action;target?:Target;replacement?:ReplacementCertificate;replacementAccepted?:boolean;ipsecEdit?:IpsecPolicyEdit;freshnessEdit?:FreshnessEdit;configuredHubs?:{id:string;organizationId:string}[];minutes:number;custodian:string;scope:string;owner:string;organizationName:string;now:number;request:(path:string,body?:unknown)=>Promise<any>;t:(fr:string,en:string)=>string}):Promise<Review>{
 const {current,action,target,minutes:mins,custodian,scope,owner,now,request,t}=input;const last=current.latestPublication,trust=current.independentTrust;
 if(!last?.policyAvailable||!last.policy||!trust||current.trustState!=="registered"||trust.pinsVerified!==true||trust.chainVerified!==true||trust.checkpoint.revision!==last.revision||!Array.isArray(trust.excludedAuthoritySha256)||!Array.isArray(trust.requiredRevokedSubjects)||!current.publicKeySha256||current.publicKeySha256!==trust.publicKeySha256||!hex(trust.trustSha256)||!hex(trust.checkpoint.publicationSha256)||!hex(last.profileSha256)||!Number.isSafeInteger(last.revision)||last.revision<1||!Number.isSafeInteger(last.expiresAt)||(action==="recover"?(last.expiresAt>now||trust.expired!==true):last.expiresAt-now<=180)||!validPolicyMinutes(mins,4)||!custodian||!scope.trim()||action==="revoke"&&(!target||last.policy.revokedSubjects.includes(target.sha256))||(action==="renew"||action==="recover")&&target)throw new Error("incomplete_trusted_state");
 if(!["renew","revoke","replace_certificate","recover","ipsec","freshness"].includes(action)||action!=="replace_certificate"&&(input.replacement||input.replacementAccepted)||action==="replace_certificate"&&(!target||target.kind!=="certificate"||!target.hubId||!target.portId||!input.replacement||input.replacementAccepted!==true))throw new Error("invalid_replacement_selection");
 if ((action === "ipsec") !== Boolean(input.ipsecEdit) || (action === "ipsec" && target)) throw new Error("invalid_ipsec_grant");
 const freshness = input.freshnessEdit;
 if ((action === "freshness") !== Boolean(freshness)) throw new Error("invalid_freshness");
 const existing = last.policy.localAccountFreshness;
 if (freshness) {
  const hubs = freshnessHubs(last.policy, input.configuredHubs ?? []);
  if (target || !hubs.includes(freshness.hubId) || !Number.isInteger(freshness.maxStaleSeconds) ||
      freshness.maxStaleSeconds < 1 || freshness.maxStaleSeconds > 10) throw new Error("invalid_freshness");
  if (existing !== undefined && (!Array.isArray(existing) ||
      existing.some(entry => !entry || typeof entry.hubId !== "string" || !Number.isInteger(entry.maxStaleSeconds) ||
        entry.maxStaleSeconds < 1 || entry.maxStaleSeconds > 10) ||
      new Set(existing.map(entry => entry.hubId)).size !== existing.length)) throw new Error("invalid_freshness");
 }
 const previousFreshness=freshness ? existing?.find(entry=>entry.hubId===freshness.hubId)?.maxStaleSeconds ?? 10 : undefined;
 const next=prepareNextPolicy(last.policy,current.organizationId,last.revision,now,now+mins*60,action==="revoke"&&target?{sha256:target.sha256,kind:target.kind}:undefined);
 const policy=action==="replace_certificate"?await replaceClientCertificate(next.policy,{hubId:target!.hubId!,portId:target!.portId!,sha256:target!.sha256},input.replacement!):next.policy;
 if (freshness) {
  const entries=policy.localAccountFreshness??[];
  policy.localAccountFreshness=entries.some(entry=>entry.hubId===freshness.hubId) ? entries.map(entry=>entry.hubId===freshness.hubId?{...entry,maxStaleSeconds:freshness.maxStaleSeconds}:entry) : [...entries,{...freshness}];
 }
 if (input.ipsecEdit) policy.ipsecTunnels = editIpsecGrant(policy.ipsecTunnels, input.ipsecEdit);
 // The current authoring API uses integer octets, including when a retained
 // snapshot supplied a base64 representation of the same public DER.
 if(action==="replace_certificate")for(const b of policy.bindings)b.certificateDer=certificateBytes(b.certificateDer);
 const removedNetworkGrants=next.removedNetworkGrants;
 const rev=await request("revocation-review/hash",{scope:scope.trim(),excludedAuthoritySha256:trust.excludedAuthoritySha256,requiredRevokedSubjects:trust.requiredRevokedSubjects});if(!hex(rev?.reviewSha256)||rev.completenessVerified!==false)throw new Error("invalid_review");
 const hashed=await request("hash",policy);if(!hex(hashed?.policySha256))throw new Error("invalid_hash");
 const approval={...createApprovalValidity(now,policy.expiresAt),mode:"PRODUCTION_NEW_INSTALLATION",operation:action==="recover"?"RECOVER_EXPIRED":"ADVANCE",authorityId:current.authorityId,organizationId:current.organizationId,owner,custodian,policySha256:hashed.policySha256,profileSha256:last.profileSha256,publicKeySha256:current.publicKeySha256,baseCheckpoint:trust.checkpoint,revocationReviewSha256:rev.reviewSha256,excludedAuthoritySha256:trust.excludedAuthoritySha256,requiredRevokedSubjects:trust.requiredRevokedSubjects};
 const requestBody={operation:"publish",issuer:null,publication:{policy,approval,issuerPath:current.issuerPath,publicKeyPath:current.publicKeyPath,previousHistory:last.historyPath,trustAnchor:trust.trustPath,trustAnchorSha256:trust.trustSha256}};
 const prepared=await request("prepare",requestBody);if(!hex(prepared?.confirmationSha256)||prepared.policySha256!==hashed.policySha256)throw new Error("invalid_review");
 if (input.ipsecEdit) {
  const { tunnelId, grant } = input.ipsecEdit;
  const previous = last.policy.ipsecTunnels?.find(entry => entry.tunnelId === tunnelId);
  return {request:requestBody, confirmationSha256:prepared.confirmationSha256, policySha256:hashed.policySha256, revision:policy.revision, ipsecEdit:input.ipsecEdit,
   summary:`${grant ? t("Autorisation du brouillon IPsec", "Authorize IPsec draft") : t("Retrait de l’autorisation IPsec", "Remove IPsec authorization")} · ${input.organizationName} · ${tunnelId} · ${last.revision} → ${policy.revision} · ${previous?.configurationSha256 ?? "∅"} → ${grant?.configurationSha256 ?? "∅"}`};
 }
 if (freshness) return {request:requestBody,confirmationSha256:prepared.confirmationSha256,policySha256:hashed.policySha256,revision:policy.revision,summary:`${t("Délai maximal des droits des comptes locaux", "Maximum local account rights age")} · ${input.organizationName} · ${freshness.hubId} · ${last.revision} → ${policy.revision} · ${previousFreshness} s → ${freshness.maxStaleSeconds} s · ${t("nouveaux droits ajoutés", "new grants added")}: 0`};
 const selectedBinding=action==="replace_certificate"?policy.bindings.find(b=>b.hubId===target!.hubId&&b.portId===target!.portId):undefined;
 const selectedModes=action==="replace_certificate"?(policy.certificateModeGrants as {hubId:string;certificateSha256:string;allowedModes:string[]}[]).find(g=>g.hubId===target!.hubId&&g.certificateSha256===input.replacement!.certificateSha256)?.allowedModes:undefined;
 const replacementSummary=action==="replace_certificate"?`${t("Remplacement du certificat client","Client certificate replacement")} · ${target!.hubId} · port ${target!.portId} · MAC ${selectedBinding!.sourceMac.map(b=>b.toString(16).padStart(2,"0")).join(":")} · VLAN ${selectedBinding!.vlanId} · ${selectedModes!.map(m=>m.toUpperCase()).join(" / ")} · ${t("ancien SHA-256","old SHA-256")}: ${target!.sha256} → ${t("nouveau SHA-256","new SHA-256")}: ${input.replacement!.certificateSha256} · ${t("Le certificat précédent perd l’accès de cette liaison. Aucun ajout automatique à la liste des révocations.","The previous certificate loses access through this binding. No automatic addition to the revocation list.")} · ${t("Port, MAC, VLAN, modes, règles et voisins conservés.","Port, MAC, VLAN, modes, rules and neighbors retained.")}`:"";
 return {request:requestBody,confirmationSha256:prepared.confirmationSha256,policySha256:hashed.policySha256,revision:policy.revision,summary:`${replacementSummary||(action==="recover"?t("Reprise après expiration","Recovery after expiry"):action==="renew"?t("Renouvellement","Renewal"):t("Révocation","Revocation"))} · ${input.organizationName} · ${current.authorityId} · ${last.revision} → ${policy.revision} · ${target?.label??t("aucune révocation ajoutée","no revocation added")} ${target?.sha256??""} · ${t("liaisons conservées","bindings retained")}: ${policy.bindings.length} ${t("certificats","certificates")}, ${policy.subjectBindings.length} AD · ${t("règles conservées","rules retained")}: ${policy.rules.length} · ${t("droits de mode conservés","mode grants retained")}: ${policy.certificateModeGrants?.length??0} · ${t("nouveaux droits ajoutés","new grants added")}: 0 · ${t("droits réseau retirés","network grants removed")}: ${removedNetworkGrants} · ${scope} · ${owner} · ${custodian} · ${new Date(policy.expiresAt*1000).toISOString()} · ${trust.trustSha256} · ${trust.checkpoint.publicationSha256}`};
}
export default function AuthorityLifecyclePanel({organizations,hubs,localHubScope,localAccounts,ipsecPolicyScope,recoveryAuthority,token,disabled,administrator,onInitialPublication}:{organizations:{id:string;name:string}[];hubs:{id:string;organizationId:string}[];localHubScope?:LocalHubScope;localAccounts?:LocalAccount[];ipsecPolicyScope?:IpsecPolicyScope;recoveryAuthority?:string;token:string;disabled:boolean;administrator:string;onInitialPublication:(authority:Authority)=>void}){
 const {t}=useLanguage();const [authorities,setAuthorities]=useState<Authority[]|null>(null),[unavailable,setUnavailable]=useState<string[]>([]),[selected,setSelected]=useState(recoveryAuthority ?? ""),[eligible,setEligible]=useState<Target[]>([]),[choice,setChoice]=useState(""),[operation,setAction]=useState<ActionSelection>(localHubScope ? "local_rights" : ipsecPolicyScope ? "ipsec" : "renew"),[minutes,setMinutes]=useState("60"),[custodian,setCustodian]=useState(""),[scope,setScope]=useState(""),[busy,setBusy]=useState(false),[notice,setNotice]=useState(""),[review,setReview]=useState<Review|null>(null);
 const [operationsOpen,setOperationsOpen]=useState(Boolean(localHubScope || ipsecPolicyScope || recoveryAuthority));
 const [freshnessHub,setFreshnessHub]=useState("");
 const [freshnessSeconds,setFreshnessSeconds]=useState("10");
 const [ipsecOperation,setIpsecOperation]=useState<"authorize"|"remove">("authorize");
 const [ipsecId,setIpsecId]=useState(ipsecPolicyScope?.tunnelId ?? "");
 const [ipsecDrafts,setIpsecDrafts]=useState<{organizationId:string;snapshot:TunnelSnapshot|null}>();
 const [localRightsAvailable,setLocalRightsAvailable]=useState(false);
 const [inventoryGeneration,setInventoryGeneration]=useState(0);
 const [newBindingsAvailable,setNewBindingsAvailable]=useState(false);
 const [newBindings,setNewBindings]=useState<NewLocalBindingDraft[]>([]);
 const [localPreview,setLocalPreview]=useState<LocalRightsPreview|null>(null);
 const [applyOnServer,setApplyOnServer]=useState(false);
 const underReview = Boolean(review || localPreview?.review);
 const [certificateFile,setCertificateFile]=useState<File|null>(null),[certificatePath,setCertificatePath]=useState(""),[replacement,setReplacement]=useState<ReplacementCertificate|null>(null),[replacementAccepted,setReplacementAccepted]=useState(false);
 const certificateInput=useRef<HTMLInputElement>(null);
 const [advanceAvailable,setAdvanceAvailable]=useState(false);
 const owner=administrator;
 const organizationFilter = localHubScope?.organizationId ?? ipsecPolicyScope?.organizationId;
 const scopedAuthorities = organizationFilter ? authorities?.filter(authority => authority.organizationId === organizationFilter) : authorities;
 const selectedAuthority = selected || (ipsecPolicyScope && scopedAuthorities?.length === 1 ? scopedAuthorities[0].authorityId : "");
 const current=scopedAuthorities?.find(a=>a.authorityId===selectedAuthority);
 const latest = current?.latestPublication;
 const trust = current?.independentTrust;
 const publicationExpired = !!latest && latest.expiresAt <= Math.floor(Date.now()/1000);
 const trustOutOfSync = !!(latest && trust) && (trust.checkpoint.revision !== latest.revision ||
   (publicationExpired && trust.expired !== true));
 const recoveryUnavailable = publicationExpired && (!trust || current?.trustState !== "registered" ||
   !trust.pinsVerified || !trust.chainVerified || !latest?.policyAvailable);
 const action = publicationExpired ? "recover" : operation;
 const freshnessChoices=current?.latestPublication?.policy ? freshnessHubs(current.latestPublication.policy,hubs) : [];
 const selectedFreshnessHub=freshnessChoices.includes(freshnessHub)?freshnessHub:"";
 const maxAgeForHub = (hubId: string) => current?.latestPublication?.policy?.localAccountFreshness
  ?.find(entry => entry.hubId === hubId)?.maxStaleSeconds ?? 10;
 const ipsecOrganization=action==="ipsec" ? current?.organizationId : undefined;
 const ipsecSnapshot=ipsecDrafts?.organizationId===ipsecOrganization ? ipsecDrafts?.snapshot : undefined;
 const ipsecSaved=ipsecSnapshot?.tunnels.find(entry=>entry.configuration.tunnel_id===ipsecId);
 const ipsecPublished=current?.latestPublication?.policy?.ipsecTunnels ?? [];
 const ipsecExisting=ipsecPublished.find(entry=>entry.tunnelId===ipsecId);
 const ipsecEdit:IpsecPolicyEdit|undefined=ipsecOperation==="remove" ?
  (ipsecExisting && {tunnelId:ipsecId,grant:null}) :
  (ipsecSaved && ipsecSaved.configurationSha256!==ipsecExisting?.configurationSha256 ? {tunnelId:ipsecId,grant:{tunnelId:ipsecId,configurationSha256:ipsecSaved.configurationSha256},draftRevision:ipsecSnapshot?.revision} : undefined);
 useEffect(()=>{
  if(!ipsecOrganization)return;
  const controller=new AbortController();
  void readTunnelDrafts(token,ipsecOrganization,controller.signal).then(snapshot=>{
   if(!controller.signal.aborted)setIpsecDrafts({organizationId:ipsecOrganization,snapshot});
  }).catch(()=>{
   if(!controller.signal.aborted)setIpsecDrafts({organizationId:ipsecOrganization,snapshot:null});
  });
  return()=>controller.abort();
 },[ipsecOrganization,token]);
 const targetKey=(x:Target)=>`${x.kind}:${x.hubId??""}:${x.portId??""}:${x.sha256}`;
 const chosen=eligible.find(x=>targetKey(x)===choice);
 function resetCertificateSelection(){
  if(certificateInput.current)certificateInput.current.value="";
  setCertificateFile(null);setCertificatePath("");setReplacement(null);setReplacementAccepted(false);
 }
 function certificateFailure(error:unknown,fallback:string){
  if(error instanceof Error&&error.message==="policy_exceeds_certificate_validity")return t("Choisissez une durée de politique compatible avec la date d’expiration du certificat de remplacement. Le certificat ne sera pas prolongé.","Choose a policy duration compatible with the replacement certificate’s expiry. The certificate will not be extended.");
  return fallback+` (${error instanceof Error?error.message:"error"})`;
 }
 async function request(path:string,body?:unknown){const response=await fetch(`/api/v1/policy-authoring/${path}`,{method:body===undefined?"GET":"POST",credentials:"same-origin",cache:"no-store",headers:{...(token?{Authorization:`Bearer ${token}`}:{ } ),...(body===undefined?{}:{"Content-Type":"application/json"})},...(body===undefined?{}:{body:JSON.stringify(body)})});
  if(!response.ok){
   if(path.startsWith("local-rights/")){
    const problem=await response.json().catch(()=>null);
    if(typeof problem?.error==="string")throw new Error(problem.error);
   }
   throw new Error(`HTTP ${response.status}`);
  }
  return response.json();
 }
 async function load(){setInventoryGeneration(value=>value+1);setBusy(true);setNotice("");setAdvanceAvailable(false);setLocalPreview(null);try{const [data,context]=await Promise.all([request("state"),request("context",{})]);if(!Array.isArray(data?.authorities)||!Array.isArray(data.unavailable)||data.authorities.length>256||data.unavailable.some((x:unknown)=>typeof x!=="string")||typeof data.advanceAvailable!=="boolean"||!administrator||context?.owner!==administrator)throw new Error("invalid_state");setAuthorities(data.authorities);setUnavailable(data.unavailable);setAdvanceAvailable(advancePublicationAvailable(data));setLocalRightsAvailable(data.localRightsPublicationAvailable===true);setNewBindingsAvailable(data.localNewBindingsAvailable===true);if(data.localRightsPublicationAvailable!==true)setAction(value=>value==="local_rights"?"renew":value);}catch(e){setAuthorities(null);setNotice(t("État des autorités indisponible.","Authority state unavailable.")+` (${e instanceof Error?e.message:"error"})`);}finally{setBusy(false);}}
 useEffect(()=>{void load();},[token]);
 useEffect(()=>{let active=true;setEligible([]);setChoice("");resetCertificateSelection();setReview(null);setLocalPreview(null);setNewBindings([]);setApplyOnServer(false);const p=current?.latestPublication?.policy;if(p&&crypto.subtle)void targets(p).then(value=>{if(active)setEligible(value);}).catch(()=>{if(active)setNotice(t("Identités de la politique indisponibles.","Policy identities unavailable."));});return()=>{active=false;};},[current]);
 async function selectReplacement(){
  if(disabled||busy||!current||action!=="replace_certificate"||!chosen||chosen.kind!=="certificate"||(!certificateFile&&!certificatePath))return;
  setBusy(true);setReplacement(null);setReplacementAccepted(false);setNotice("");
  try{
   if(!validPolicyMinutes(Number(minutes),4))throw new Error("invalid_validity");
   let response:unknown,uploaded:number[]|undefined;
   if(certificateFile){
    if(certificateFile.size<1||certificateFile.size>8192)throw new Error("invalid_file");
    uploaded=Array.from(new Uint8Array(await certificateFile.arrayBuffer()));
    response=await request("certificate/import",{certificateDerBase64:btoa(String.fromCharCode(...uploaded))});
   }else response=await request("certificate/select",{certificatePath});
   const inspected=await inspectReplacementCertificate(response,uploaded);
   // Reject duplicate/revoked certificates and stale selectors before offering
   // confirmation. The publication review repeats this pure transformation.
   const now=Math.floor(Date.now()/1000),last=current.latestPublication!;
   const candidate=prepareNextPolicy(last.policy!,current.organizationId,last.revision,now,now+Number(minutes)*60).policy;
   await replaceClientCertificate(candidate,{hubId:chosen.hubId!,portId:chosen.portId!,sha256:chosen.sha256},inspected);
   setReplacement(inspected);
  }catch(e){setNotice(certificateFailure(e,t("Certificat public de remplacement refusé ou indisponible. Vérifiez le DER, son empreinte et la liaison choisie.","Replacement public certificate refused or unavailable. Check the DER, its fingerprint and the selected binding.")));}finally{setBusy(false);}
 }
 function localRightsFailure(error: unknown) {
  const code = error instanceof Error ? error.message : "error";
  switch (code) {
   case "local_rights_revision_changed":
    return t("La révision des comptes a changé ou est en cours d’écriture. Rouvrez la revue depuis le hub.", "The account revision changed or is being written. Reopen the review from the hub.");
   case "local_rights_policy_changed":
    return t("La politique de départ a changé. Actualisez la liste des autorités.", "The base policy changed. Refresh the authority list.");
   case "local_rights_trust_unavailable":
    return t("La politique exige un point de contrôle indépendant vérifié pour sa dernière révision.", "The policy requires a verified independent checkpoint for its latest revision.");
   case "local_rights_candidate_refused":
    return t("L’autorité a refusé le brouillon. Vérifiez les règles et les dépendances réseau des liaisons concernées.", "The authority rejected the draft. Check the rules and network dependencies of the affected bindings.");
   case "local_rights_policy_unavailable":
    return t("La politique de départ doit être valide pendant encore plus de trois minutes.", "The base policy must be valid for more than three more minutes.");
   case "local_binding_subject_unavailable":
    return t("Un compte est déjà lié, révoqué ou sans droit effectif. Vérifiez les comptes du hub.", "An account is already bound, revoked, or has no effective rights. Check the hub's accounts.");
   case "local_binding_coordinates_invalid":
    return t("Renseignez un port, un VLAN et une adresse MAC unicast valides.", "Enter a valid port, VLAN and unicast MAC address.");
   case "local_binding_port_or_mac_in_use":
    return t("Le port ou la MAC est déjà utilisé dans ce périmètre.", "The port or MAC is already in use in this scope.");
   case "local_binding_segment_confirmation_required":
    return t("Vérifiez et confirmez le raccordement au segment Ethernet du VLAN.", "Check and confirm attachment to the VLAN's Ethernet segment.");
   case "local_binding_rule_peer_invalid":
    return t("Une règle cible un port indisponible pour ce hub et ce VLAN.", "A rule targets a port unavailable to this hub and VLAN.");
   case "local_binding_router_rules_required":
    return t("Pour L3, sélectionnez l’interface du VLAN et autorisez explicitement les deux sens de trafic avec son port.", "For L3, select the VLAN interface and explicitly allow both directions of traffic with its port.");
   case "local_binding_neighbor_invalid":
    return t("Renseignez une IPv4 voisine utilisable dans le sous-réseau de l’interface.", "Enter a usable neighbor IPv4 address in the interface subnet.");
   case "local_binding_neighbor_in_use":
    return t("L’IPv4 ou la MAC est déjà liée à un voisin différent, ou la table de voisins est pleine.", "The IPv4 or MAC is already assigned to a different neighbor, or the neighbor table is full.");
   case "local_binding_limit":
   case "local_binding_rule_limit":
    return t("La modification dépasse la capacité de liaisons ou de règles de la politique.", "The change exceeds the policy's binding or rule capacity.");
   case "review_expired_or_changed":
    return t("La revue a expiré ou a changé. Préparez une nouvelle revue.", "The review expired or changed. Prepare a new review.");
   default:
    return t("La revue des droits locaux a échoué.", "The local rights review failed.") + ` (${code})`;
  }
 }
 async function prepare(e:FormEvent){e.preventDefault();if(busy||disabled||underReview||!advanceAvailable||!current||trustOutOfSync||recoveryUnavailable)return;setBusy(true);setNotice("");setReview(null);setLocalPreview(null);try{
  if (action === "local_rights") {
   const latest = current.latestPublication;
   if (!localRightsAvailable || !localHubScope || localHubScope.organizationId !== current.organizationId || !latest?.policyAvailable || !hex(latest.policySha256)) throw new Error("invalid_review");
   const attachments = newBindings.map(newLocalBindingRequest);
   if (attachments.length > 0 && (!newBindingsAvailable || !localAccounts)) throw new Error("invalid_review");
   const result = await request("local-rights/prepare", {
    organizationId: localHubScope.organizationId, hubId: localHubScope.hubId, accountRevision: localHubScope.revision,
    authorityId: current.authorityId, basePolicySha256: latest.policySha256, custodian: custodian.trim(), revocationScope: scope.trim(),
    ...(attachments.length > 0 ? { newBindings: attachments } : {})
   });
   const preview = localRightsPreview(result, localHubScope.hubId, localHubScope.revision, latest.revision);
   const submittedRules = new Set(attachments.flatMap(binding => [
     ...binding.fromPorts.map(port => `${port}:${binding.portId}`),
     ...binding.toPorts.map(port => `${binding.portId}:${port}`)
   ]));
   const reviewedRules = new Set(preview.addedRules.map(rule => `${rule.fromPort}:${rule.toPort}`));
   if (preview.addedBindings.length !== attachments.length || attachments.some(binding => !preview.addedBindings.some(reported =>
     reported.subjectId === binding.subjectId && reported.portId === binding.portId && reported.vlanId === binding.vlanId &&
     reported.sourceMac === binding.sourceMac.toLowerCase() && reported.joinsEthernetSegment === binding.joinEthernetSegment &&
     reported.routerPortId === binding.routerPortId && reported.neighborAddress === binding.neighborAddress)) ||
     reviewedRules.size !== preview.addedRules.length || reviewedRules.size !== submittedRules.size ||
     [...reviewedRules].some(rule => !submittedRules.has(rule))) throw new Error("invalid_review");
   setLocalPreview(preview);
   return;
  }
  const target=action==="renew"||action==="recover"||action==="ipsec"||action==="freshness"?undefined:chosen;
  if (action==="ipsec" && !ipsecEdit) throw new Error("invalid_ipsec_grant");
  if (action==="ipsec") await checkIpsecDraft(current.organizationId, ipsecEdit!);
  const prepared=await buildAdvanceReview({current,action,target,configuredHubs:hubs,freshnessEdit:action==="freshness"?{hubId:selectedFreshnessHub,maxStaleSeconds:Number(freshnessSeconds)}:undefined,ipsecEdit:action==="ipsec"?ipsecEdit:undefined,...(action==="replace_certificate"?{replacement:replacement??undefined,replacementAccepted}:{}),minutes:Number(minutes),custodian,scope,owner,organizationName:organizations.find(o=>o.id===current.organizationId)?.name||current.organizationId,now:Math.floor(Date.now()/1000),request,t});
  setReview(prepared);
 }catch(e){setNotice(action === "local_rights" ? localRightsFailure(e) : certificateFailure(e,t("Préparation indisponible ou refusée. Vérifiez la validité de la politique et le checkpoint indépendant.","Preparation unavailable or refused. Check policy validity and the independent checkpoint.")));}finally{setBusy(false);}}
 function targetFor(planned:{revision:number;policySha256:string}):PublishedPolicyTarget|null {
  if(!current||!hex(current.independentTrust?.trustSha256))return null;
  return { organizationId:current.organizationId, authorityId:current.authorityId, revision:planned.revision,
   policySha256:planned.policySha256, trustSha256:current.independentTrust.trustSha256 };
 }
 const applicationConsent = <label><input type="checkbox" checked={applyOnServer} disabled={busy||disabled}
   onChange={e=>setApplyOnServer(e.target.checked)}/>{t("Appliquer cette révision au moteur. J’autorise la déconnexion des sessions si nécessaire. Sur une installation historique, j’autorise la garde du checkpoint sur ce serveur et le redémarrage.",
   "Apply this revision to the engine. I authorize disconnecting sessions if needed. On a legacy installation, I authorize checkpoint custody on this server and a restart.")}</label>;
 async function checkIpsecDraft(organizationId:string,edit:IpsecPolicyEdit) {
  if (!edit.grant) return;
  const snapshot=await readTunnelDrafts(token,organizationId);
  if (snapshot.revision!==edit.draftRevision || !snapshot.tunnels.some(draft=>draft.configuration.tunnel_id===edit.tunnelId && draft.configurationSha256===edit.grant?.configurationSha256))
   throw new Error(t("Le brouillon IPsec a changé. Rechargez les tunnels avant de poursuivre.", "The IPsec draft changed. Reload the tunnels before continuing."));
 }
 async function confirmPublication(planned:{revision:number;policySha256:string}, publish:()=>Promise<any>, publicationOnly:string) {
  const target=targetFor(planned);
  let published=false;
  try {
   if(applyOnServer&&(!target||(await readTransitionRecovery(token)).manualReviewRequired))
    throw new Error("policy_transition_recovery_required");
   const result=await publish();
   if(result?.policySha256!==planned.policySha256||typeof result.historyPath!=="string")throw new Error("invalid_response");
   published=true;
   if(target&&applyOnServer) {
    const applied=await applyPublishedPolicy(target,token,scope.trim(),request,true,true);
    setNotice(`${applied.applicationState === "applied" ? t("Appliqué par le moteur", "Applied by the engine") : t("En attente de confirmation par le moteur", "Waiting for engine confirmation")} · ${t("révision", "revision")} ${applied.policyRevision}`);
   } else setNotice(publicationOnly);
  } catch(error) {
   setNotice((published
    ? t("Politique publiée. Son application par le moteur reste non confirmée. Vérifiez le point de contrôle et l’état du moteur avant toute reprise.",
        "Policy published. Application by the engine is unconfirmed. Check the checkpoint and engine state before resuming.")
    : t("Publication non confirmée. Actualisez l’inventaire avant toute nouvelle revue.", "Publication unconfirmed. Refresh the inventory before another review."))
     + ` (${error instanceof Error?error.message:"error"})`);
  } finally {
   setAuthorities(null);
   setAdvanceAvailable(false);
   setApplyOnServer(false);
   setBusy(false);
  }
 }
 async function confirmLocalRights() {
  const planned = localPreview?.review;
  if (!planned || busy || disabled || !advanceAvailable || !localRightsAvailable) return;
  setLocalPreview(null);
  setBusy(true);
  setNotice("");
  await confirmPublication(planned,()=>request("local-rights/confirm", { confirmationSha256: planned.confirmationSha256 }),
   t("Droits locaux publiés. Enregistrez le point de contrôle de cette révision avant la transition du moteur.", "Local rights published. Register this revision's checkpoint before transitioning the engine."));
 }
 async function confirm(){
  if(!review||busy||disabled||!advanceAvailable)return;
  const planned=review;setReview(null);setBusy(true);setNotice("");
  await confirmPublication(planned,async()=>{
   if (planned.ipsecEdit && current) await checkIpsecDraft(current.organizationId,planned.ipsecEdit);
   return request("confirm",{request:planned.request,confirmationSha256:planned.confirmationSha256});
  },
  planned.ipsecEdit ? t("Autorisation IPsec publiée. État du moteur IPsec indisponible.", "IPsec authorization published. IPsec engine status is unavailable.") :
   t("Politique publiée. Enregistrez le point de contrôle avant la transition du moteur.",
    "Policy published. Register its checkpoint before transitioning the engine."));
 }
 return <section className="panel policy-authority" aria-label={t("Cycle de politique", "Policy lifecycle")}><h2>{t("Inventaire des autorités et de la confiance", "Authority and trust inventory")}</h2><p>{t("Sélectionnez une autorité pour consulter ses publications vérifiées et l’état observé sur le moteur.", "Select an authority to view its verified publications and observed engine state.")}</p><button type="button" className="secondary" disabled={busy||underReview} onClick={()=>void load()}>{t("Actualiser", "Refresh")}</button>{notice&&<p role="status">{notice}</p>}{authorities===null?<p>{t("Inventaire indisponible ou en cours de chargement.","Inventory unavailable or loading.")}</p>:<><label>{t("Autorité", "Authority")} <select value={selectedAuthority} disabled={busy||underReview} onChange={e=>setSelected(e.target.value)}><option value="">{t("Choisir", "Choose")}</option>{scopedAuthorities?.map(a=><option value={a.authorityId} key={a.authorityId}>{organizations.find(o=>o.id===a.organizationId)?.name||a.organizationId} · {a.authorityId}</option>)}</select></label>{scopedAuthorities?.length === 0 && <p>{t("Aucune autorité lisible pour cette organisation.", "No readable authority for this organization.")}</p>}{unavailable.length>0&&<p role="alert">{t("Certaines autorités ne peuvent pas être lues", "Some authorities cannot be read")}: {unavailable.join(", ")}</p>}</>}
 {current&&<><p>{t("Clé publique", "Public key")}: {current.publicKeySha256??t("indisponible", "unavailable")} · {t("Confiance indépendante", "Independent trust")}: {current.trustState}</p><p>{t("Dernière révision", "Latest revision")}: {current.latestPublication?.revision??t("aucune", "none")} · {current.independentTrust?.chainVerified===true?t("Chaîne vérifiée par le serveur.","Chain verified by the server."):t("Chaîne non vérifiée lors de cette lecture.","Chain not verified by this read.")}</p>{current.latestPublication===null&&current.publicKeySha256&&<button type="button" className="secondary" disabled={disabled||busy||underReview} onClick={()=>onInitialPublication(current)}>{t("Utiliser pour la publication initiale", "Use for initial publication")}</button>}{current.trustState!=="registered"&&<p>{t("Un ancrage et un checkpoint indépendants enregistrés sont requis avant ADVANCE.","A registered independent trust anchor and checkpoint are required before ADVANCE.")}</p>}{current.latestPublication?.policyAvailable===false&&<p role="alert">{t("Politique précédente non entièrement prise en charge : aucune réécriture n’est proposée.","Previous policy is not fully supported: no rewrite is offered.")}</p>}
 {latest&&<details><summary>{t("Détails de la publication et de sa vérification", "Publication and verification details")}</summary><dl><dt>{t("Empreinte de la dernière politique", "Latest policy fingerprint")}</dt><dd><code>{latest.policySha256}</code></dd><dt>{t("Expiration de la publication (UTC)", "Publication expiry (UTC)")}</dt><dd>{Number.isFinite(latest.expiresAt) && latest.expiresAt >= 0 && latest.expiresAt <= 253402300799 ? new Date(latest.expiresAt * 1000).toISOString() : t("indisponible", "unavailable")}</dd><dt>{t("Révision du checkpoint indépendant", "Independent checkpoint revision")}</dt><dd>{trust?.checkpoint.revision ?? t("indisponible", "unavailable")}</dd></dl></details>}
 <AuthorityEngineObservation key={`${current.organizationId}:${current.authorityId}:${inventoryGeneration}`} organizationId={current.organizationId}
  authorityId={current.authorityId} token={token} published={current.latestPublication ?? undefined} disabled={disabled||busy||underReview}/>
 <AuthorityPublicationAudit key={`${current.authorityId}:${inventoryGeneration}`}
  organizationId={current.organizationId} authorityId={current.authorityId} token={token}/>
 <details><summary>{t("Confiance et transition du moteur", "Trust and engine transition")}</summary><AuthorityTrustRegistration key={current.authorityId} authorityId={current.authorityId} organizationId={current.organizationId} token={token} disabled={disabled||busy||underReview} onRegistered={()=>void load()}/>
 {current.latestPublication&&<PolicyTransitionPanel key={`${current.authorityId}:${current.latestPublication.revision}`} organizationId={current.organizationId} authorityId={current.authorityId} policyRevision={current.latestPublication.revision} token={token} disabled={disabled||busy||underReview}/>}</details>
 {(trustOutOfSync || recoveryUnavailable) && <p role="alert">{publicationExpired
   ? t("Reprise bloquée. Les autorisations ont expiré et le serveur ne peut pas confirmer la dernière version avec la preuve de confiance enregistrée. La reprise exige une preuve vérifiée pour cette version auprès du dépositaire configuré.",
       "Recovery blocked. Access permissions have expired and the server cannot verify the latest version against the registered trust record. Recovery requires a verified record for that version from the configured custodian.")
   : t("Publication en attente de vérification. Les opérations de l’autorité reprendront une fois la dernière version confirmée par le dépositaire configuré.",
       "Publication pending verification. Authority operations will resume after the configured custodian confirms the latest version.")}</p>}
 {latest?.policyAvailable && latest.policy && <details><summary>{t("Identités de la politique existante", "Identities in the existing policy")}</summary>{eligible.length===0?<p>{t("Aucune identité lisible, ou calcul des empreintes indisponible.","No readable identities, or fingerprints unavailable.")}</p>:<ul>{eligible.map(x=><li key={`${x.kind}:${x.label}`}>{x.label} · {x.sha256} · {latest.policy!.revokedSubjects.includes(x.sha256)?t("révoquée", "revoked"):t("non révoquée", "not revoked")}</li>)}</ul>}</details>}
 {!trustOutOfSync && !recoveryUnavailable && <details open={operationsOpen} onToggle={event=>setOperationsOpen(event.currentTarget.open)}><summary>{publicationExpired ? t("Rétablir les accès VPN", "Restore VPN access") : t("Opérations de l’autorité", "Authority operations")}</summary>
 {!advanceAvailable&&<p role="status">{t("Cycle de politique indisponible : le serveur ne l’autorise pas actuellement.","Policy lifecycle unavailable: the server does not currently enable it.")}</p>}
 <form onSubmit={e=>void prepare(e)}><fieldset disabled={disabled||busy||underReview||!advanceAvailable||current.trustState!=="registered"||!current.latestPublication?.policyAvailable}>
  {!publicationExpired && <label>{t("Action", "Action")} <select value={operation} onChange={e=>{setAction(e.target.value as ActionSelection);setChoice("");setLocalPreview(null);resetCertificateSelection();}}>
   {localHubScope && localRightsAvailable && <option value="local_rights">{t("Reporter les droits locaux du hub", "Update policy with the hub's local rights")}</option>}
   <option value="renew">{t("Renouveler les droits existants", "Renew existing permissions")}</option>
   <option value="freshness">{t("Modifier le délai maximal des droits locaux", "Edit maximum local rights age")}</option>
   <option value="ipsec">{t("Gérer une autorisation IPsec", "Manage IPsec authorization")}</option>
   <option value="revoke">{t("Révoquer une identité", "Revoke an identity")}</option>
   <option value="replace_certificate">{t("Remplacer le certificat d’un client", "Replace a client certificate")}</option>
  </select></label>}
  {action==="freshness"&&<>
   <label>{t("Hub", "Hub")} <select required value={selectedFreshnessHub} onChange={e=>{
    setFreshnessHub(e.target.value);
    setFreshnessSeconds(String(maxAgeForHub(e.target.value)));
   }}><option value="">{t("Choisir", "Choose")}</option>{freshnessChoices.map(id=><option key={id} value={id}>{id}</option>)}</select></label>
   {freshnessChoices.length===0&&<p role="status">{t("Aucun hub configuré ou présent dans les liaisons de cette organisation.", "No configured hub or hub in this organization's bindings.")}</p>}
   {selectedFreshnessHub&&<p>{t("Délai actuel", "Current age limit")} · {maxAgeForHub(selectedFreshnessHub)} s</p>}
   <label>{t("Nouveau délai maximal en secondes (1 à 10)", "New maximum age in seconds (1 to 10)")} <input type="number" min="1" max="10" step="1" required value={freshnessSeconds} onChange={e=>setFreshnessSeconds(e.target.value)}/></label>
  </>}
  {action==="ipsec"&&<>
   <label>{t("Action IPsec", "IPsec action")} <select value={ipsecOperation} onChange={event=>setIpsecOperation(event.target.value==="remove"?"remove":"authorize")}>
    <option value="authorize">{t("Autoriser le brouillon enregistré", "Authorize saved draft")}</option><option value="remove">{t("Retirer l’autorisation publiée", "Remove published authorization")}</option>
   </select></label>
   <label>{t("Tunnel IPsec", "IPsec tunnel")} <select required value={ipsecId} onChange={event=>setIpsecId(event.target.value)}><option value="">{t("Choisir", "Choose")}</option>
    {ipsecOperation==="remove" ? ipsecPublished.map(grant=><option key={grant.tunnelId} value={grant.tunnelId}>{grant.tunnelId}</option>) :
     ipsecSnapshot?.tunnels.map(draft=><option key={draft.configuration.tunnel_id} value={draft.configuration.tunnel_id}>{draft.label} · {draft.configuration.tunnel_id}</option>)}
   </select></label>
   {ipsecOperation==="authorize"&&ipsecSnapshot===null&&<p role="alert">{t("Brouillons IPsec indisponibles.", "IPsec drafts are unavailable.")}</p>}
   {ipsecExisting&&<p>{t("Empreinte IPsec publiée", "Published IPsec fingerprint")} · {ipsecExisting.configurationSha256}</p>}
   {ipsecOperation==="authorize"&&ipsecSaved&&<>
    <p>{ipsecSaved.label} · {ipsecSaved.configuration.ike_version.toUpperCase()} · {ipsecSaved.configuration.local_address} → {ipsecSaved.configuration.remote_endpoint}</p>
    <p>{t("Sous-réseaux locaux", "Local subnets")} · {ipsecSaved.configuration.local_subnets.join(", ")}</p>
    <p>{t("Sous-réseaux distants", "Remote subnets")} · {ipsecSaved.configuration.remote_subnets.join(", ")}</p>
    <p>{t("Empreinte du brouillon", "Draft fingerprint")} · {ipsecSaved.configurationSha256}</p>
   </>}
  </>}
  {(action==="revoke"||action==="replace_certificate")&&<label>{action==="replace_certificate"?t("Liaison certificat existante", "Existing certificate binding"):t("Identité existante", "Existing identity")} <select required value={choice} onChange={e=>{setChoice(e.target.value);resetCertificateSelection();}}>
   <option value="">{t("Choisir", "Choose")}</option>
   {eligible.filter(x=>(action!=="replace_certificate"||x.kind==="certificate")&&!current.latestPublication?.policy?.revokedSubjects.includes(x.sha256)).map(x=><option key={`${x.kind}:${x.label}`} value={targetKey(x)}>{x.label} · {x.sha256}</option>)}
  </select></label>}
  {action==="replace_certificate"&&<>
   {chosen&&<p>{t("Ancien certificat SHA-256", "Previous certificate SHA-256")}: {chosen.sha256} · {t("Réseau VPN", "VPN network")}: {chosen.hubId} · {t("Port", "Port")}: {chosen.portId} · MAC: {chosen.mac} · {t("Modes", "Modes")}: {chosen.modes?.map(m=>m.toUpperCase()).join(" / ")||t("aucun", "none")}</p>}
   <label>{t("Nouveau certificat public DER", "New public DER certificate")} <input ref={certificateInput} type="file" accept=".cer,.der,application/pkix-cert" onChange={e=>{setCertificateFile(e.target.files?.[0]??null);setCertificatePath("");setReplacement(null);setReplacementAccepted(false);}}/></label>
   <details><summary>{t("Avancé : fichier déjà sur le serveur", "Advanced: file already on server")}</summary><label>{t("Chemin du certificat public de remplacement", "Replacement public certificate path")} <input value={certificatePath} onChange={e=>{resetCertificateSelection();setCertificatePath(e.target.value);}}/></label></details>
   <button type="button" className="secondary" disabled={!chosen||!certificateFile&&!certificatePath} onClick={()=>void selectReplacement()}>{t("Vérifier le certificat de remplacement", "Inspect replacement certificate")}</button>
   {replacement&&<><p>{replacement.subject} · {t("Nouveau SHA-256", "New SHA-256")}: {replacement.certificateSha256} · {replacement.notAfter}. {t("Chaîne et compatibilité TLS client non vérifiées par cette sélection.", "Chain and TLS client compatibility are not verified by this selection.")}</p>
    <label><input type="checkbox" checked={replacementAccepted} onChange={e=>setReplacementAccepted(e.target.checked)}/>{t("Je confirme que l’ancien certificat perdra l’accès de cette liaison. Aucun ajout automatique à la liste des révocations.", "I confirm that the previous certificate will lose access through this binding. No automatic addition to the revocation list.")}</label></>}
   <p>{t("Le remplacement conserve le port, la MAC, le VLAN, les modes, les règles et les voisins. Les autres liaisons restent présentes. Aucun certificat privé n’est demandé.", "Replacement retains the port, MAC, VLAN, modes, rules and neighbors. Other bindings remain present. No private certificate is requested.")}</p>
  </>}
  {action === "recover" && <p>{t("Cette reprise conserve tous les droits, routes, segments et révocations. Seules les dates et la révision changent. Le moteur doit prendre en charge les publications de reprise.", "Recovery retains all grants, routes, segments and revocations. Only dates and revision change. The engine must support recovery publications.")}</p>}
  {action === "local_rights"
    ? <p>{t("La révision proposée conserve l’échéance de la politique et reprend les droits enregistrés pour les liaisons locales de ce hub.", "The proposed revision keeps the policy expiry and uses the saved rights for this hub's local bindings.")}</p>
    : <label>{t("Validité en minutes (4 à 10 080, soit 7 jours maximum)","Validity in minutes (4 to 10,080, up to 7 days)")} <input type="number" min="4" max={MAX_POLICY_MINUTES} required value={minutes} onChange={e=>setMinutes(e.target.value)}/></label>}
  {action === "local_rights" && newBindingsAvailable && localHubScope && localAccounts && current.latestPublication?.policy &&
    <LocalRightsBindingEditor key={current.authorityId} hubId={localHubScope.hubId} policy={current.latestPublication.policy}
      accounts={localAccounts} drafts={newBindings} onChange={drafts => { setNewBindings(drafts); setLocalPreview(null); }}/>}
  <label>{t("Dépositaire", "Custodian")} <input required value={custodian} onChange={e=>setCustodian(e.target.value)}/></label>
  <label>{t("Périmètre de revue des révocations", "Revocation review scope")} <input required value={scope} onChange={e=>setScope(e.target.value)}/></label>
  <p>{action==="ipsec"?t("La revue publie une autorisation de configuration. État du moteur IPsec indisponible.","The review publishes a configuration authorization. IPsec engine status is unavailable."):t("La revue permet de publier la révision ou de l’appliquer au moteur avec garde du point de contrôle sur ce serveur.","The review allows publication or application to the engine with the checkpoint stored on this server.")}</p>
  <button className="primary" disabled={(action==="ipsec"&&!ipsecEdit)||(action==="replace_certificate"&&(!replacement||!replacementAccepted||!chosen))}>{action==="ipsec"?t("Préparer la revue IPsec", "Prepare IPsec review"):t("Préparer la revue", "Prepare review")}</button>
 </fieldset></form>

 {review&&<><h3>{t("Vérifier la publication", "Review publication")}</h3><p>{review.summary}</p><p>{t("Empreinte de politique", "Policy fingerprint")}: {review.policySha256}</p><p>{t("La revue expire après deux minutes.","Review expires after two minutes.")}</p>{!review.ipsecEdit&&targetFor(review)&&applicationConsent}<button type="button" className="primary" disabled={busy||disabled} onClick={()=>void confirm()}>{applyOnServer?t("Appliquer", "Apply"):t("Confirmer la publication", "Confirm publication")}</button><button type="button" className="secondary" disabled={busy} onClick={()=>{setReview(null);setApplyOnServer(false);}}>{t("Modifier", "Edit")}</button></>}
 {localPreview && <><LocalRightsPublicationReview preview={localPreview}/>{localPreview.review && <>
   <p>{t("La revue expire après deux minutes.", "Review expires after two minutes.")}</p>
   {targetFor(localPreview.review)&&applicationConsent}
   <button type="button" className="primary" disabled={busy||disabled} onClick={()=>void confirmLocalRights()}>{applyOnServer?t("Appliquer", "Apply"):t("Confirmer la publication des droits locaux", "Confirm local rights publication")}</button>
   <button type="button" className="secondary" disabled={busy} onClick={()=>{setLocalPreview(null);setApplyOnServer(false);}}>{t("Modifier", "Edit")}</button>
 </>}</>}
 </details>}</>}
 </section>;
}
