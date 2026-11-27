import { auditHeaders } from "./auditReason.ts";
type RebindEndpoint={address:string;port:number;allowedPeers:string[];serverCertificateSha256:string};
export type TransitionReview={reviewId:string;confirmationSha256:string;policyRevision:number;policySha256?:string;oldConfigSha256:string;newConfigSha256:string;directoryMigration?:boolean;organizationRebind?:boolean;rebindEndpoint?:RebindEndpoint|null;startWhenStopped?:boolean;serviceInterruptionRequired:true;applied:false;automaticRollbackAfterStart:false};
export type TransitionResult={policyRevision:number;policySha256?:string;serviceState?:"Running"|"Stopped";engineVerified:boolean;applicationState:"applied"|"pending";sessionInterruptionRequired?:boolean;vpnTrafficQualified:false;replayJournalsRestored:false};
export type RecoveryOperation={operationId:string;startMayHaveBeenAttempted:boolean;manualReviewRequired:true;replayJournalsMustNotBeRestored:true};
export type IndexedPolicyChangeRecovery={organizationId:string;authorityId:string;policyRevision:string;sessionsQuiesced:boolean};
export type TransitionRecovery={manualReviewRequired:boolean;operations:RecoveryOperation[];indexedPolicyChange?:IndexedPolicyChangeRecovery};
export class TransitionRefused extends Error {constructor(readonly status:number,readonly detail:unknown){super(`HTTP ${status}`);}}
const hash=(value:unknown):value is string=>typeof value==="string"&&/^[a-fA-F0-9]{64}$/.test(value);
export function parseTransitionReview(value:unknown,expectedRevision:number,expectedDirectoryMigration=false,expectedOrganizationRebind=false,expectedStartWhenStopped=false):TransitionReview{
 if(!value||typeof value!=="object")throw new Error("invalid_review");const v=value as Record<string,unknown>;
 if(v.ok!==true||typeof v.reviewId!=="string"||!/^[a-f0-9]{32}$/.test(v.reviewId)||!hash(v.confirmationSha256)||!Number.isSafeInteger(v.policyRevision)||v.policyRevision!==expectedRevision||v.policySha256!==undefined&&!hash(v.policySha256)||!hash(v.oldConfigSha256)||!hash(v.newConfigSha256)||v.serviceInterruptionRequired!==true||v.applied!==false||v.automaticRollbackAfterStart!==false||
    v.directoryMigration!==undefined&&typeof v.directoryMigration!=="boolean"||(v.directoryMigration===true)!==expectedDirectoryMigration||v.organizationRebind!==undefined&&typeof v.organizationRebind!=="boolean"||(v.organizationRebind===true)!==expectedOrganizationRebind||
    v.startWhenStopped!==undefined&&typeof v.startWhenStopped!=="boolean"||(v.startWhenStopped===true)!==expectedStartWhenStopped)throw new Error("invalid_review");
 if(expectedOrganizationRebind){
  if(!v.rebindEndpoint||typeof v.rebindEndpoint!=="object")throw new Error("invalid_rebind_endpoint");
  const endpoint=v.rebindEndpoint as Record<string,unknown>;
  if(typeof endpoint.address!=="string"||!endpoint.address||typeof endpoint.port!=="number"||
     !Number.isInteger(endpoint.port)||endpoint.port<1||endpoint.port>65535||
     !Array.isArray(endpoint.allowedPeers)||endpoint.allowedPeers.length<1||endpoint.allowedPeers.length>32||
     endpoint.allowedPeers.some(peer=>typeof peer!=="string"||!peer)||!hash(endpoint.serverCertificateSha256))
   throw new Error("invalid_rebind_endpoint");
 }else if(v.rebindEndpoint!==undefined&&v.rebindEndpoint!==null)throw new Error("unexpected_rebind_endpoint");
 return v as TransitionReview;
}
export function parseTransitionResult(value:unknown,expectedRevision:number,expectedSha256?:string):TransitionResult{
 if(!value||typeof value!=="object")throw new Error("invalid_result");const v=value as Record<string,unknown>;
 if(v.ok!==true||v.policyRevision!==expectedRevision||
    v.policySha256!==undefined&&!hash(v.policySha256)||expectedSha256!==undefined&&v.policySha256!==expectedSha256||
    !(v.serviceState==="Running"||v.serviceState==="Stopped")||typeof v.engineVerified!=="boolean"||v.serviceState==="Stopped"&&v.engineVerified!==false||v.vpnTrafficQualified!==false||v.replayJournalsRestored!==false)throw new Error("invalid_result");
 const claimedState = v.engineVerified ? "applied" : "pending";
 const legacy = v.configurationWritten === undefined && v.applicationState === undefined;
 if (legacy ? v.applied !== true :
     v.configurationWritten !== true || v.applied !== v.engineVerified || v.applicationState !== claimedState ||
     v.engineVerified && !hash(v.policySha256)) throw new Error("invalid_result");
 const applicationState = v.engineVerified && hash(v.policySha256) ? "applied" : "pending";
 return { ...v, applicationState } as TransitionResult;
}
export function parseTransitionRecovery(value:unknown):TransitionRecovery{
 if(!value||typeof value!=="object"||Array.isArray(value))throw new Error("invalid_recovery");const v=value as Record<string,unknown>;
 if(typeof v.manualReviewRequired!=="boolean"||!Array.isArray(v.operations)||v.operations.length>128||v.manualReviewRequired!==(v.operations.length>0))throw new Error("invalid_recovery");
 const seen=new Set<string>();for(const entry of v.operations){if(!entry||typeof entry!=="object"||Array.isArray(entry))throw new Error("invalid_recovery");const item=entry as Record<string,unknown>;
  if(typeof item.operationId!=="string"||!/^transition-[a-f0-9]{32}$/.test(item.operationId)||seen.has(item.operationId)||typeof item.startMayHaveBeenAttempted!=="boolean"||item.manualReviewRequired!==true||item.replayJournalsMustNotBeRestored!==true)throw new Error("invalid_recovery");seen.add(item.operationId);
 }
 const pending=v.indexedPolicyChange;
 if(pending!=null){
  if(typeof pending!=="object"||Array.isArray(pending))throw new Error("invalid_recovery");
  const change=pending as Record<string,unknown>,id=/^[A-Za-z0-9_.-]{1,64}$/;
  if(typeof change.organizationId!=="string"||!id.test(change.organizationId)||
     typeof change.authorityId!=="string"||!id.test(change.authorityId)||
     typeof change.policyRevision!=="string"||!/^[1-9][0-9]{0,19}$/.test(change.policyRevision)||
     typeof change.sessionsQuiesced!=="boolean")throw new Error("invalid_recovery");
 }
 return {manualReviewRequired:v.manualReviewRequired,operations:v.operations as RecoveryOperation[],
  ...(pending!=null?{indexedPolicyChange:pending as IndexedPolicyChangeRecovery}:{})};
}
export async function readTransitionRecovery(token:string,signal?:AbortSignal):Promise<TransitionRecovery>{
 const response=await fetch("/api/v1/engine-setup/policy/recovery",{method:"GET",credentials:"same-origin",cache:"no-store",headers:token?{Authorization:`Bearer ${token}`}:{},signal});
 if(!response.ok)throw new Error(`HTTP ${response.status}`);return parseTransitionRecovery(await response.json());
}
export async function transitionPost(path:"prepare"|"confirm"|"stage",token:string,reason:string,body:unknown):Promise<unknown>{
 const response=await fetch(`/api/v1/engine-setup/policy/${path}`,{method:"POST",credentials:"same-origin",cache:"no-store",headers:{"Content-Type":"application/json",...(token?{Authorization:`Bearer ${token}`}:{ }),...auditHeaders(reason)},body:JSON.stringify(body)});
 let value:unknown;try{value=await response.json();}catch{throw new Error("invalid_response");}
 if(!response.ok)throw new TransitionRefused(response.status,value);return value;
}

export type PublishedPolicyTarget = {organizationId:string;authorityId:string;revision:number;policySha256:string;trustSha256:string};
type AuthoringPost = (path:string, body:unknown)=>Promise<any>;

export async function confirmReviewedLocalRights(confirmationSha256:string, policySha256:string, post:AuthoringPost,
 applyToEngine = false, startWhenStopped = false, acceptPhysicalBridgeMembership = false):Promise<boolean>{
 if((startWhenStopped||acceptPhysicalBridgeMembership)&&!applyToEngine)throw new Error("invalid_application_consent");
 const result:unknown = await post("local-rights/confirm", {confirmationSha256,
  ...(applyToEngine ? {applyToEngine:true} : {}), ...(startWhenStopped ? {startWhenStopped:true} : {}),
  ...(acceptPhysicalBridgeMembership ? {acceptPhysicalBridgeMembership:true} : {})});
 if(!result || typeof result!=="object" || Array.isArray(result))throw new Error("publication_unconfirmed");
 const publication = result as Record<string, unknown>;
 if(publication.policySha256!==policySha256 || typeof publication.historyPath!=="string" ||
    publication.serverApplication!==undefined && (!applyToEngine || publication.serverApplication!=="pending"))
  throw new Error("publication_unconfirmed");
 return publication.serverApplication==="pending";
}

// Call only after an administrator approved applying this exact publication,
// storing its checkpoint on this server and starting the engine if stopped.
export async function applyPublishedPolicy(target:PublishedPolicyTarget,token:string,reason:string,post:AuthoringPost,startWhenStopped=true,acceptSessionInterruption=false):Promise<TransitionResult>{
 const {organizationId,authorityId,revision,policySha256,trustSha256}=target;
 if(!hash(policySha256)||!hash(trustSha256)||!Number.isSafeInteger(revision)||revision<1||!reason.trim())throw new Error("invalid_application_target");
 const stage=await transitionPost("stage",token,reason,{organizationId,authorityId,revision,policySha256,trustSha256,reason,
  ...(acceptSessionInterruption ? {acceptSessionInterruption:true} : {})});
 if(!stage||typeof stage!=="object")throw new Error("invalid_stage_response");
 const staged=stage as Record<string,unknown>;
 if(staged.ok!==true)throw new Error("invalid_stage_response");
 if(staged.mode==="indexed"){
  if(staged.staged!==true||staged.policyRevision!==revision||staged.policySha256!==policySha256||
     typeof staged.engineVerified!=="boolean"||staged.applied!==staged.engineVerified||
     staged.applicationState!==(staged.engineVerified?"applied":"pending")||
     staged.sessionInterruptionRequired!==undefined&&typeof staged.sessionInterruptionRequired!=="boolean"||
     staged.sessionInterruptionRequired===true&&(staged.engineVerified||acceptSessionInterruption))throw new Error("invalid_stage_response");
  return {policyRevision:revision,policySha256,engineVerified:staged.engineVerified,
   applicationState:staged.engineVerified?"applied":"pending",vpnTrafficQualified:false,replayJournalsRestored:false,
   ...(staged.sessionInterruptionRequired===true?{sessionInterruptionRequired:true}:{})};
 }
 if(staged.mode!=="legacy")throw new Error("invalid_stage_response");
 const recovery=await readTransitionRecovery(token);
 if(recovery.manualReviewRequired)throw new Error("policy_transition_recovery_required");
 const request={organizationId,authorityId,revision,acceptSameMachineCustody:true,expectedPolicySha256:policySha256,expectedTrustSha256:trustSha256};
 const placement=await post("trust/place/prepare",request);
 if(!hash(placement?.confirmationSha256)||placement?.policySha256!==policySha256||placement.trustSha256!==trustSha256||
    !hash(placement.checkpointSha256)||placement.signatureConsistent!==true||
    placement.request?.authorityId!==authorityId||placement.request?.organizationId!==organizationId||placement.request?.revision!==revision)
  throw new Error("checkpoint_review_changed");
 const registration=await post("trust/place/confirm",{request,confirmationSha256:placement.confirmationSha256});
 if(registration?.registered!==true||registration?.chainVerified!==true||registration.policySha256!==policySha256||
    registration.selection?.authorityId!==authorityId||registration.selection?.organizationId!==organizationId||
    registration.selection?.trustSha256!==trustSha256||registration.selection?.checkpointSha256!==placement.checkpointSha256)
  throw new Error("checkpoint_registration_unconfirmed");
 const preparation=await transitionPost("prepare",token,reason,{organizationId,authorityId,reason,
  expectedPolicySha256:policySha256,startWhenStopped});
 const review=parseTransitionReview(preparation,revision,false,false,startWhenStopped);
 if(review.policySha256!==policySha256)throw new Error("engine_policy_changed");
 const applied=await transitionPost("confirm",token,reason,{reviewId:review.reviewId,confirmationSha256:review.confirmationSha256,acceptInterruption:true});
 const result=parseTransitionResult(applied,revision,policySha256);
 if(result.applicationState!=="applied")throw new Error("engine_policy_not_observed");
 return result;
}
