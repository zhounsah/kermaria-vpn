export const MAX_POLICY_MINUTES=10080;
export const MAX_POLICY_SECONDS=MAX_POLICY_MINUTES*60;
export function validPolicyMinutes(minutes:number,min:number):boolean{return Number.isInteger(minutes)&&minutes>=min&&minutes<=MAX_POLICY_MINUTES;}
export function createApprovalValidity(issuedAt:number,policyExpiresAt:number):{version:3;approvedAt:number;expiresAt:number;policyExpiresAt:number}{
 if(!Number.isSafeInteger(issuedAt)||issuedAt<0||!Number.isSafeInteger(policyExpiresAt)||policyExpiresAt<=issuedAt||policyExpiresAt-issuedAt>MAX_POLICY_SECONDS)throw new Error("invalid_validity");
 return {version:3,approvedAt:issuedAt,expiresAt:issuedAt+Math.min(policyExpiresAt-issuedAt,14400),policyExpiresAt};
}
export type RetainedPolicy={organizationId:string;revision:number;issuedAt:number;expiresAt:number;bindings:unknown[];subjectBindings:unknown[];rules:unknown[];revokedSubjects:string[];router:{clientNetworks:{certificateSha256:string}[];[key:string]:unknown}|null;certificateModeGrants?:unknown[];[key:string]:unknown};
export function prepareNextPolicy<T extends RetainedPolicy>(previous:T,organizationId:string,revision:number,issuedAt:number,expiresAt:number,revocation?:{sha256:string;kind:"certificate"|"directory"}):{policy:T;removedNetworkGrants:number}{
 if(previous.organizationId!==organizationId||previous.revision!==revision||!Number.isSafeInteger(revision)||revision<1||!Number.isSafeInteger(issuedAt)||!Number.isSafeInteger(expiresAt)||expiresAt<=issuedAt||expiresAt-issuedAt>MAX_POLICY_SECONDS||!Array.isArray(previous.bindings)||!Array.isArray(previous.subjectBindings)||!Array.isArray(previous.rules)||!Array.isArray(previous.revokedSubjects)||previous.certificateModeGrants!==undefined&&previous.certificateModeGrants!==null&&!Array.isArray(previous.certificateModeGrants))throw new Error("invalid_policy");
 if(revocation&&(!/^[a-f0-9]{64}$/.test(revocation.sha256)||previous.revokedSubjects.includes(revocation.sha256)))throw new Error("invalid_revocation");
 const policy=structuredClone(previous);policy.revision=revision+1;policy.issuedAt=issuedAt;policy.expiresAt=expiresAt;let removedNetworkGrants=0;
 if(revocation){policy.revokedSubjects=[...policy.revokedSubjects,revocation.sha256];if(revocation.kind==="certificate"&&policy.router?.clientNetworks){const original=policy.router.clientNetworks;policy.router.clientNetworks=original.filter(x=>x.certificateSha256!==revocation.sha256);removedNetworkGrants=original.length-policy.router.clientNetworks.length;}}
 return {policy,removedNetworkGrants};
}
