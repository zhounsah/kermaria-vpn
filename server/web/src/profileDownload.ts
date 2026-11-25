export type VerifiedProfileDownload={bytes:Uint8Array<ArrayBuffer>;filename:string};
export type ReviewedProfileEndpoint = { address: string; port: number; serverCertificateSha256: string; additionalServerCertificateSha256?: string[] };
const pinPattern = /^[A-F0-9]{64}$/;
function validExtraPins(value: unknown, scalar: unknown): value is string[] {
 return Array.isArray(value) && value.length >= 1 && value.length <= 3 &&
   value.every(pin => typeof pin === "string" && pinPattern.test(pin) && pin !== scalar) &&
   new Set(value).size === value.length;
}
export async function verifyCertificateReview(primaryDer: string, extraDer: string[], scalar: unknown, extras: unknown): Promise<string[]> {
 async function fingerprint(der: string, maxBytes: number): Promise<string> {
   if (typeof der !== "string" || der.length > 4 * Math.ceil(maxBytes / 3) || !crypto.subtle) throw new Error("invalid_certificate");
   const binary = atob(der);
   if (!binary.length || binary.length > maxBytes || btoa(binary) !== der) throw new Error("invalid_certificate");
   const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
   return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), b => b.toString(16).padStart(2,"0")).join("").toUpperCase();
 }
 if (typeof scalar !== "string" || !pinPattern.test(scalar) || await fingerprint(primaryDer, 65536) !== scalar || extraDer.length > 3) throw new Error("certificate_review_mismatch");
 const actual = await Promise.all(extraDer.map(der => fingerprint(der, 8192)));
 if (!actual.length) {
   if (extras !== undefined && extras !== null) throw new Error("certificate_review_mismatch");
 } else if (!validExtraPins(extras, scalar) || actual.length !== extras.length || actual.some((pin, i) => pin !== extras[i])) throw new Error("certificate_review_mismatch");
 return actual;
}
export function safeProfileFilename(value:unknown):string{
 const base=typeof value==="string"?value.split(/[\\/]/).pop()??"":"";
 const safe=base.replace(/[^A-Za-z0-9._-]/g,"_").replace(/^\.+/,"").slice(0,75);
 return safe&&/\.json$/i.test(safe)?safe:"kermaria-profile.json";
}
export async function verifyProfileDownload(value:unknown,expected:{profileSha256:string;profileId:string;authentication:string;ethernetDhcp?:boolean;rootEmbedded:boolean;rootDerBase64:string;endpoints?:ReviewedProfileEndpoint[]}):Promise<VerifiedProfileDownload>{
 if(!value||typeof value!=="object")throw new Error("invalid_document");const r=value as Record<string,unknown>;
 if(r.profileSha256!==expected.profileSha256||r.clientInstalled!==false||r.policySigned!==false||r.rootImportedToSystem!==false||typeof r.profileDocumentBase64!=="string"||r.profileDocumentBase64.length>87384||!/^[a-f0-9]{64}$/.test(String(r.documentSha256))||!crypto.subtle)throw new Error("invalid_document");
 const binary=atob(r.profileDocumentBase64);if(binary.length<1||binary.length>65536||btoa(binary)!==r.profileDocumentBase64)throw new Error("invalid_document");
 const bytes=Uint8Array.from(binary,c=>c.charCodeAt(0));const hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),b=>b.toString(16).padStart(2,"0")).join("");if(hash!==r.documentSha256)throw new Error("document_digest_mismatch");
 const doc:unknown=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
 if(!doc||typeof doc!=="object"||Array.isArray(doc))throw new Error("invalid_document");const d=doc as Record<string,unknown>;
 if(d.Mode!=="ACTIVE_CANDIDATE"||!Array.isArray(d.Profiles)||d.Profiles.length!==1||!d.Profiles[0]||typeof d.Profiles[0]!=="object"||Array.isArray(d.Profiles[0]))throw new Error("invalid_document");
 const profile=d.Profiles[0] as Record<string,unknown>;
 if(profile.Id!==expected.profileId||profile.Authentication!==expected.authentication||(expected.ethernetDhcp?(profile.EthernetDhcp!==true||profile.LocalIp!==""||profile.PeerIp!==""||profile.PeerMac!==""):profile.EthernetDhcp!==undefined)||(expected.rootEmbedded?profile.TrustedRootDerBase64!==expected.rootDerBase64:profile.TrustedRootDerBase64!==undefined&&profile.TrustedRootDerBase64!==null))throw new Error("profile_review_mismatch");
 // Additional pins cannot be accepted without an explicit endpoint review, even on legacy calls.
 if (profile.TlsEndpoints !== undefined && profile.TlsEndpoints !== null) {
   if (!Array.isArray(profile.TlsEndpoints)) throw new Error("profile_endpoint_review_mismatch");
   for (const endpoint of profile.TlsEndpoints) {
     if (!endpoint || typeof endpoint !== "object" || Array.isArray(endpoint)) throw new Error("profile_endpoint_review_mismatch");
     if (Object.keys(endpoint).some(key => key.toLowerCase() === "additionalservercertificatesha256" && key !== "AdditionalServerCertificateSha256")) throw new Error("profile_endpoint_review_mismatch");
     if (Object.hasOwn(endpoint, "AdditionalServerCertificateSha256")) {
       if (!expected.endpoints || !validExtraPins(endpoint.AdditionalServerCertificateSha256, endpoint.ServerCertificateSha256 ?? profile.TlsServerCertificateSha256)) throw new Error("profile_endpoint_review_mismatch");
     }
   }
 }
 if (expected.endpoints) {
   const first = expected.endpoints[0];
   const endpoints = profile.TlsEndpoints;
   if (!first || profile.TransportRemoteIp !== first.address || profile.TransportRemotePort !== first.port ||
       profile.TlsServerCertificateSha256 !== first.serverCertificateSha256 ||
       !Array.isArray(endpoints) || endpoints.length !== expected.endpoints.length ||
       !expected.endpoints.every((reviewed, index) => {
         const endpoint = endpoints[index];
         const extras = endpoint?.AdditionalServerCertificateSha256;
         const reviewedExtras = reviewed.additionalServerCertificateSha256;
         const expectedExtrasValid = reviewedExtras === undefined || validExtraPins(reviewedExtras, reviewed.serverCertificateSha256);
         const extrasMatch = reviewedExtras === undefined ? extras === undefined :
           Array.isArray(extras) && extras.length === reviewedExtras.length && extras.every((pin: unknown, i: number) => pin === reviewedExtras[i]);
         return expectedExtrasValid && extrasMatch && endpoint && endpoint.Address === reviewed.address && endpoint.Port === reviewed.port &&
             (index !== 0 || endpoint.ServerCertificateSha256 === undefined) &&
             (endpoint.ServerCertificateSha256 ?? profile.TlsServerCertificateSha256) === reviewed.serverCertificateSha256;
       })) throw new Error("profile_endpoint_review_mismatch");
 }
 function safeKeys(v:unknown):boolean {if(!v||typeof v!=="object")return true;if(Array.isArray(v))return v.every(safeKeys);return Object.entries(v).every(([key,item])=>!/(private.?key|password|secret|token)/i.test(key)&&safeKeys(item));}
 if(!safeKeys(doc))throw new Error("unexpected_sensitive_field");
 const allowed=new Set(["Id","DisplayName","LocalMac","PeerMac","LocalIp","PeerIp","Port","Vlan","Revision","AdapterName","TransportLocalIp","TransportRemoteIp","TransportRemotePort","ServerName","Organization","Hub","RootSha256","ClientSha256","DeploymentScope","NetworkAccessEndpoint","DnsServers","WindowsAuthenticationEndpoint","AutomaticTransportBinding","TlsEndpoints","Protocol","LabAuthorization","HttpProxy","WssEndpoint","TlsServerCertificateSha256","Authentication","TrustedRootDerBase64","EthernetDhcp"]);
 if(Object.keys(d).some(key=>key!=="Mode"&&key!=="Profiles")||Object.keys(profile).some(key=>!allowed.has(key)))throw new Error("unknown_profile_field");
 return {bytes,filename:safeProfileFilename(r.downloadFileName)};
}
