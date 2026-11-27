export type ProtocolContract = {id:string; implementation:"available"|"unavailable"; qualification:"unverified"; reason:string};
const listenerCounters = { activeSessions: "active_sessions", framesSent: "frames_sent", framesReceived: "frames_received",
  bytesSent: "bytes_sent", bytesReceived: "bytes_received" } as const;
export type UnavailableMetric="connections_accepted"|"admissions_rejected"|"connections_dropped"|typeof listenerCounters[keyof typeof listenerCounters];
export type ObservedListener = {id:string;instanceId:string;type:"tls_tcp"|"quic_udp"|"wss_data";bind:string;port:number;state:"listening"|"draining"|"disabled"|"stopped";metricsUnavailable?:UnavailableMetric[];activeSessions:string|null;framesSent:string|null;framesReceived:string|null;bytesSent:string|null;bytesReceived:string|null};
export type ProtocolOrganization = {organizationId:string;state:"observed"|"unconfigured"|"unavailable";data:{revision:string;listeners:ObservedListener[]}|null};
export type ProtocolSnapshot = {protocols:ProtocolContract[];organizations:ProtocolOrganization[]|null;runtimeAvailable:boolean;reason:string|null};
const listenerTypeByProtocol: Readonly<Partial<Record<string, ObservedListener["type"]>>> = {
 "tls-tcp": "tls_tcp",
 quic: "quic_udp",
 wss: "wss_data",
};
export function protocolRuntime(snapshot: ProtocolSnapshot, protocol: ProtocolContract) {
 const type = Object.hasOwn(listenerTypeByProtocol, protocol.id) ? listenerTypeByProtocol[protocol.id] : undefined;
 const organizations = snapshot.organizations ?? [];
 const listeners = type ? organizations.flatMap(organization =>
  (organization.data?.listeners ?? []).filter(listener => listener.type === type)
 ) : [];
 if (listeners.some(listener => listener.state === "listening")) return { state: "listening" as const, listeners };
 if (listeners.some(listener => listener.state === "draining")) return { state: "draining" as const, listeners };
 if (protocol.implementation === "unavailable")
  return { state: protocol.id === "quic" ? "paused" as const : "unavailable" as const, listeners };
 if (listeners.some(listener => listener.state === "stopped" || listener.state === "disabled"))
  return { state: "stopped" as const, listeners };
 if (snapshot.organizations === null || organizations.some(organization => organization.state === "unavailable") || !type)
  return { state: "unknown" as const, listeners };
 return { state: "unconfigured" as const, listeners };
}
const id=(x:unknown,max:number)=>typeof x==="string"&&new RegExp(`^[A-Za-z0-9_-]{1,${max}}$`).test(x);
const counter=(x:unknown)=>typeof x==="string"&&/^(0|[1-9][0-9]{0,19})$/.test(x)&&BigInt(x)<=18446744073709551615n;
const knownMetrics = ["connections_accepted", "admissions_rejected", "connections_dropped", ...Object.values(listenerCounters)];
function validMetrics(listener: Record<string, unknown>): boolean {
 const missing = listener.metricsUnavailable === undefined ? [] : listener.metricsUnavailable;
 return Array.isArray(missing) && missing.length <= knownMetrics.length && new Set(missing).size === missing.length &&
  missing.every(metric => knownMetrics.includes(metric)) &&
  Object.entries(listenerCounters).every(([field, metric]) => missing.includes(metric) ? listener[field] === null : counter(listener[field]));
}
export function parseProtocolSnapshot(value:unknown):ProtocolSnapshot {
 if(!value||typeof value!=="object")throw new Error("invalid response");
 const d=value as Record<string,unknown>;
 if(d.available!==true||d.source!=="compiled_contract_and_engine_listeners"||!Array.isArray(d.protocols)||d.protocols.length>64||typeof d.runtimeAvailable!=="boolean"||!(d.reason===null||typeof d.reason==="string"&&d.reason.length<=1024)||!(d.organizations===null||Array.isArray(d.organizations)&&d.organizations.length<=4096))throw new Error("invalid response");
 if(d.organizations===null&&(d.runtimeAvailable!==false||d.reason!=="engine_connection_configuration_unavailable"))throw new Error("invalid unavailable state");
 const ids=new Set<string>();
 for(const v of d.protocols){if(!v||typeof v!=="object")throw new Error("invalid protocol");const p=v as Record<string,unknown>;
  if(typeof p.id!=="string"||!/^[a-z0-9-]{1,64}$/.test(p.id)||ids.has(p.id)||!["available","unavailable"].includes(p.implementation as string)||p.qualification!=="unverified"||typeof p.reason!=="string"||p.reason.length>1024)throw new Error("invalid protocol");ids.add(p.id);
 }
 const orgs=new Set<string>();
 for(const v of d.organizations??[]){if(!v||typeof v!=="object")throw new Error("invalid organization");const o=v as Record<string,unknown>;
  if(!id(o.organizationId,64)||orgs.has(o.organizationId as string)||!["observed","unconfigured","unavailable"].includes(o.state as string))throw new Error("invalid organization");orgs.add(o.organizationId as string);
  if(o.state!=="observed"){if(o.data!==null)throw new Error("invalid unknown state");continue;}
  if(!o.data||typeof o.data!=="object")throw new Error("missing observation");const data=o.data as Record<string,unknown>;
  if(!counter(data.revision)||data.revision==="0"||!Array.isArray(data.listeners)||data.listeners.length>96)throw new Error("invalid observation");
  const instances=new Set<string>();
  for(const item of data.listeners){if(!item||typeof item!=="object")throw new Error("invalid listener");const l=item as Record<string,unknown>;
   if(!id(l.id,64)||!id(l.instanceId,160)||instances.has(l.instanceId as string)||!["tls_tcp","quic_udp","wss_data"].includes(l.type as string)||typeof l.bind!=="string"||l.bind.length<1||l.bind.length>128||!Number.isInteger(l.port)||Number(l.port)<1||Number(l.port)>65535||!["listening","draining","disabled","stopped"].includes(l.state as string)||!validMetrics(l))throw new Error("invalid listener");instances.add(l.instanceId as string);
  }
 }
 const organizations=d.organizations as ProtocolOrganization[]|null;
 if(organizations!==null){const observed=organizations.some(o=>o.state==="observed");if(d.runtimeAvailable!==observed||d.reason!==(observed?null:"no_listener_runtime_observed"))throw new Error("inconsistent runtime");}
 return {protocols:d.protocols as ProtocolContract[],organizations,runtimeAvailable:d.runtimeAvailable as boolean,reason:d.reason as string|null};
}
export async function readProtocolSnapshot(token:string,signal?:AbortSignal):Promise<ProtocolSnapshot>{
 const response=await fetch("/api/v1/administration/protocols",{cache:"no-store",credentials:"same-origin",headers:token?{Authorization:`Bearer ${token}`}:{},signal});
 if(!response.ok)throw new Error(`HTTP ${response.status}`);
 return parseProtocolSnapshot(await response.json());
}
