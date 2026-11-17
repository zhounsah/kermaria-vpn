type State="observed"|"unconfigured"|"unavailable";
export type SessionOrganization={organizationId:string;state:State;revision:string|null;sessions:{hubId:string;portId:number;generation:string;state:"admitted"|"connected";identityType:string|null;layer:string|null}[]|null};
export type PortOrganization={organizationId:string;state:State;data:{semantics:"engine_policy_admission_not_connectivity";hubs:{id:string;ports:{id:number;admission:"admitted"|"not_admitted"}[]}[]}|null};
export type Reading<T>={status:"ready";organizations:T[];receivedAt:string}|{status:"unavailable"};
const object=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==="object"&&!Array.isArray(v);
const id=(v:unknown)=>typeof v==="string"&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(v);
const state=(v:unknown):v is State=>v==="observed"||v==="unconfigured"||v==="unavailable";
const port=(v:unknown)=>Number.isInteger(v)&&Number(v)>0&&Number(v)<=4294967295;
function organizations(value:unknown,source:string,expected:string[]):Record<string,unknown>[] {
 if(!object(value)||value.available!==true||value.source!==source||!Array.isArray(value.organizations)||value.organizations.length>4096||value.organizations.length!==expected.length||new Set(expected).size!==expected.length)throw new Error("invalid scope");
 const seen=new Set<string>(),allowed=new Set(expected);
 for(const org of value.organizations){if(!object(org)||!id(org.organizationId)||!allowed.has(org.organizationId as string)||seen.has(org.organizationId as string)||!state(org.state))throw new Error("invalid organization");seen.add(org.organizationId as string);}
 return value.organizations as Record<string,unknown>[];
}
export function parseOverviewSessions(value:unknown,expected:string[]):SessionOrganization[]{
 if(!object(value)||value.inventoryAvailable!==false)throw new Error("invalid inventory");
 const entries=organizations(value,"effective_engine_sessions",expected);
 for(const org of entries){if(org.state!=="observed"){if(org.revision!==null||org.sessions!==null)throw new Error("invalid unknown sessions");continue;}
  if(typeof org.revision!=="string"||!/^[1-9][0-9]{0,19}$/.test(org.revision)||!Array.isArray(org.sessions)||org.sessions.length>256)throw new Error("invalid sessions");
  const seen=new Set<string>();for(const s of org.sessions){if(!object(s)||!id(s.hubId)||!port(s.portId)||typeof s.generation!=="string"||!/^[a-f0-9]{32}$/.test(s.generation)||!(s.identityType===null||s.identityType==="directory"||s.identityType==="certificate")||!((s.identityType==="directory"||s.identityType==="certificate")&&s.state==="admitted"&&(s.layer==="L2"||s.layer==="L3")||(s.identityType===null||s.identityType==="certificate")&&s.state==="connected"&&s.layer===null))throw new Error("invalid session");const key=JSON.stringify([s.hubId,s.portId]);if(seen.has(key))throw new Error("duplicate session");seen.add(key);}
 }
 return entries as SessionOrganization[];
}
export function parseOverviewPorts(value:unknown,expected:string[]):PortOrganization[]{
 const entries=organizations(value,"engine_status",expected);
 for(const org of entries){if(org.state!=="observed"){if(org.data!==null)throw new Error("invalid unknown ports");continue;}
  if(!object(org.data)||org.data.semantics!=="engine_policy_admission_not_connectivity"||!Array.isArray(org.data.hubs)||org.data.hubs.length>256)throw new Error("invalid port observation");const hubs=new Set<string>();
  for(const h of org.data.hubs){if(!object(h)||!id(h.id)||hubs.has(h.id as string)||!Array.isArray(h.ports)||h.ports.length>256)throw new Error("invalid hub");hubs.add(h.id as string);const ports=new Set<number>();for(const p of h.ports){if(!object(p)||!port(p.id)||ports.has(p.id as number)||!(p.admission==="admitted"||p.admission==="not_admitted"))throw new Error("invalid port");ports.add(p.id as number);}}
 }
 return entries as PortOrganization[];
}
export function summarizeOverview<T extends {state:State}>(reading:Reading<T>,expectedCount:number,count:(org:T)=>number):{kind:"unknown"}|{kind:"complete"|"partial";count:number;observed:number;unknown:number}{
 if(reading.status!=="ready"||expectedCount===0||reading.organizations.length!==expectedCount)return {kind:"unknown"};
 const observed=reading.organizations.filter(o=>o.state==="observed");if(observed.length===0)return {kind:"unknown"};
 return {kind:observed.length===expectedCount?"complete":"partial",count:observed.reduce((sum,o)=>sum+count(o),0),observed:observed.length,unknown:expectedCount-observed.length};
}
export async function readOverview<T>(path:string,token:string,expected:string[],parse:(value:unknown,expected:string[])=>T[],signal:AbortSignal):Promise<Reading<T>>{
 try{const response=await fetch(path,{credentials:"same-origin",cache:"no-store",headers:token?{Authorization:`Bearer ${token}`}:{},signal});if(!response.ok)throw new Error("unavailable");const result=parse(await response.json(),expected);return {status:"ready",organizations:result,receivedAt:new Date().toISOString()};}catch{if(signal.aborted)throw new Error("aborted");return {status:"unavailable"};}
}
