export const MAX_POLICY_MINUTES=10080;
export const MAX_POLICY_SECONDS=MAX_POLICY_MINUTES*60;
export function validPolicyMinutes(minutes:number,min:number):boolean{return Number.isInteger(minutes)&&minutes>=min&&minutes<=MAX_POLICY_MINUTES;}
export function createApprovalValidity(issuedAt:number,policyExpiresAt:number):{version:3;approvedAt:number;expiresAt:number;policyExpiresAt:number}{
 if(!Number.isSafeInteger(issuedAt)||issuedAt<0||!Number.isSafeInteger(policyExpiresAt)||policyExpiresAt<=issuedAt||policyExpiresAt-issuedAt>MAX_POLICY_SECONDS)throw new Error("invalid_validity");
 return {version:3,approvedAt:issuedAt,expiresAt:issuedAt+Math.min(policyExpiresAt-issuedAt,14400),policyExpiresAt};
}
export type RetainedPolicy={organizationId:string;revision:number;issuedAt:number;expiresAt:number;bindings:unknown[];subjectBindings:unknown[];rules:unknown[];revokedSubjects:string[];router:{clientNetworks:{certificateSha256:string;hubId?:string;portId?:number}[];[key:string]:unknown}|null;certificateModeGrants?:unknown[];[key:string]:unknown};
export function prepareNextPolicy<T extends RetainedPolicy>(previous:T,organizationId:string,revision:number,issuedAt:number,expiresAt:number,revocation?:{sha256:string;kind:"certificate"|"directory"}):{policy:T;removedNetworkGrants:number}{
 if(previous.organizationId!==organizationId||previous.revision!==revision||!Number.isSafeInteger(revision)||revision<1||!Number.isSafeInteger(issuedAt)||!Number.isSafeInteger(expiresAt)||expiresAt<=issuedAt||expiresAt-issuedAt>MAX_POLICY_SECONDS||!Array.isArray(previous.bindings)||!Array.isArray(previous.subjectBindings)||!Array.isArray(previous.rules)||!Array.isArray(previous.revokedSubjects)||previous.certificateModeGrants!==undefined&&previous.certificateModeGrants!==null&&!Array.isArray(previous.certificateModeGrants))throw new Error("invalid_policy");
 if(revocation&&(!/^[a-f0-9]{64}$/.test(revocation.sha256)||previous.revokedSubjects.includes(revocation.sha256)))throw new Error("invalid_revocation");
 const policy=structuredClone(previous);policy.revision=revision+1;policy.issuedAt=issuedAt;policy.expiresAt=expiresAt;let removedNetworkGrants=0;
 if(revocation){policy.revokedSubjects=[...policy.revokedSubjects,revocation.sha256];if(revocation.kind==="certificate"&&policy.router?.clientNetworks){const original=policy.router.clientNetworks;policy.router.clientNetworks=original.filter(x=>x.certificateSha256!==revocation.sha256);removedNetworkGrants=original.length-policy.router.clientNetworks.length;}}
 return {policy,removedNetworkGrants};
}

export type CertificateDer = number[] | string;
export type ReplacementCertificate = {certificateDer:number[];certificateSha256:string;subject:string;notAfter:string};
export type CertificateSelector = {hubId:string;portId:number;sha256:string};
type CertificateBinding = {certificateDer:CertificateDer;hubId:string;portId:number;vlanId:number;sourceMac:number[];[key:string]:unknown};
const isHash=(s:unknown):s is string=>typeof s==="string"&&/^[a-f0-9]{64}$/.test(s);
const record=(v:unknown):v is Record<string,unknown>=>v!==null&&typeof v==="object"&&!Array.isArray(v);
export function certificateBytes(value:unknown):number[]{
 if(typeof value==="string"){
  if(value.length<4||value.length>10924||! /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))throw new Error("invalid_certificate");
  const decoded=atob(value);if(btoa(decoded)!==value)throw new Error("invalid_certificate");value=Array.from(decoded,c=>c.charCodeAt(0));
 }
 if(!Array.isArray(value)||value.length<1||value.length>8192||value.some(b=>!Number.isInteger(b)||b<0||b>255))throw new Error("invalid_certificate");
 return [...value];
}
export async function certificateFingerprint(value:unknown):Promise<string>{
 const bytes=new Uint8Array(certificateBytes(value));
 return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),b=>b.toString(16).padStart(2,"0")).join("");
}
// The existing authenticated import/select API parses X.509 and rejects CA
// certificates. Verify its bounded DER and digest before accepting the selection.
export async function inspectReplacementCertificate(value:unknown,uploaded?:number[]):Promise<ReplacementCertificate>{
 if(!record(value)||!isHash(value.certificateSha256)||typeof value.subject!=="string"||typeof value.notAfter!=="string"||!Number.isFinite(Date.parse(value.notAfter))||Date.parse(value.notAfter)<=Date.now()||value.chainValidated!==false||value.certificateModeGranted!==false)throw new Error("invalid_certificate_response");
 const certificateDer=certificateBytes(value.certificateDer);
 if(uploaded&&(uploaded.length!==certificateDer.length||uploaded.some((b,i)=>b!==certificateDer[i])))throw new Error("certificate_mismatch");
 if(await certificateFingerprint(certificateDer)!==value.certificateSha256)throw new Error("certificate_mismatch");
 return {certificateDer,certificateSha256:value.certificateSha256,subject:value.subject,notAfter:value.notAfter};
}
export async function replaceClientCertificate<T extends RetainedPolicy>(previous:T,selector:CertificateSelector,replacement:ReplacementCertificate):Promise<T>{
 const notAfter=Date.parse(replacement.notAfter),policyExpiryMs=previous.expiresAt*1000;
 if(!Number.isSafeInteger(previous.expiresAt)||previous.expiresAt<=0||!Number.isSafeInteger(policyExpiryMs))throw new Error("invalid_policy_expiry");
 if(!selector.hubId||!Number.isInteger(selector.portId)||selector.portId<1||selector.portId>4294967295||!isHash(selector.sha256)||!isHash(replacement.certificateSha256)||!Number.isFinite(notAfter)||notAfter<=Date.now()||replacement.certificateSha256===selector.sha256||previous.revokedSubjects.includes(selector.sha256)||previous.revokedSubjects.includes(replacement.certificateSha256))throw new Error("invalid_replacement");
 if(policyExpiryMs>notAfter)throw new Error("policy_exceeds_certificate_validity");
 const der=certificateBytes(replacement.certificateDer);
 if(await certificateFingerprint(der)!==replacement.certificateSha256)throw new Error("certificate_mismatch");
 const matches=previous.bindings.filter(b=>record(b)&&b.hubId===selector.hubId&&b.portId===selector.portId);
 if(matches.length!==1)throw new Error("unknown_certificate_binding");
 const binding=matches[0] as CertificateBinding;
 if(await certificateFingerprint(binding.certificateDer)!==selector.sha256)throw new Error("certificate_mismatch");
 if(!Number.isInteger(binding.vlanId)||binding.vlanId<1||binding.vlanId>4094||!Array.isArray(binding.sourceMac)||binding.sourceMac.length!==6||binding.sourceMac.some(b=>!Number.isInteger(b)||b<0||b>255)||binding.sourceMac.every(b=>b===0)||(binding.sourceMac[0]&1)!==0)throw new Error("invalid_certificate_binding");
 for(const other of previous.bindings){if(other!==binding&&record(other)&&other.hubId===selector.hubId){
  const otherHash=await certificateFingerprint(other.certificateDer);
  // Mode grants are keyed by hub and certificate, not by port. Mutating one
  // shared selector would change the rights of an unrelated binding.
  if(otherHash===selector.sha256||otherHash===replacement.certificateSha256)throw new Error("ambiguous_certificate_binding");
 }}
 const grants=previous.certificateModeGrants;
 if(!Array.isArray(grants))throw new Error("missing_certificate_modes");
 const selectedGrants=grants.filter(g=>record(g)&&g.hubId===selector.hubId&&g.certificateSha256===selector.sha256);
 if(selectedGrants.length!==1)throw new Error("missing_certificate_modes");
 const modes=(selectedGrants[0] as Record<string,unknown>).allowedModes;
 if(!Array.isArray(modes)||modes.length<1||modes.length>2||modes.some(m=>m!=="l2"&&m!=="l3")||new Set(modes).size!==modes.length||grants.some(g=>record(g)&&g.hubId===selector.hubId&&g.certificateSha256===replacement.certificateSha256))throw new Error("invalid_certificate_modes");
 const policy=structuredClone(previous);
 const index=previous.bindings.indexOf(binding);
 // Policy requests use integer octets. Normalize only the selected binding;
 // callers can decode base64 snapshots at their existing API boundary.
 (policy.bindings[index] as CertificateBinding).certificateDer=der;
 (policy.certificateModeGrants![grants.indexOf(selectedGrants[0])] as Record<string,unknown>).certificateSha256=replacement.certificateSha256;
 if(policy.router?.clientNetworks){for(const network of policy.router.clientNetworks){
  if(!record(network))throw new Error("invalid_client_network");
  if(network.hubId===selector.hubId&&network.portId===selector.portId){
   if(network.certificateSha256!==selector.sha256)throw new Error("client_network_mismatch");
   network.certificateSha256=replacement.certificateSha256;
  }
 }}
 return policy;
}
