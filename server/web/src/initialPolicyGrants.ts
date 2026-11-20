import { isLocalPasswordSubject } from "./passwordSubject.ts";

export type GrantDraft={id:string;name:string;hubId:string;port:number;vlan:number;mac:string;modes:("l2"|"l3")[];neighborIp:string;identity:{kind:"directory";sid:string}|{kind:"certificate";der:number[];sha256:string}};
export type GrantRule={from:string;to:string};
export type RouterDraft={id:string;port:number;hubId:string;vlan:number;address:string;network:string;prefix:number;mac:string;mtu:number};
const mac=(s:string)=>/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(s)&&s.toLowerCase()!=="00:00:00:00:00:00"&&(parseInt(s.slice(0,2),16)&1)===0;
const bytes=(s:string)=>s.split(":").map(x=>parseInt(x,16));
const ip=(s:string)=>{const parts=s.split(".");return parts.length===4&&parts.every(x=>/^(0|[1-9][0-9]{0,2})$/.test(x)&&Number(x)<=255);};
export function compileInitialGrants(organizationId:string,grants:GrantDraft[],rules:GrantRule[],router:RouterDraft|null){
 if(!organizationId||grants.length<1||grants.length>256)throw new Error("grant_required");
 const ids=new Set<string>(),ports=new Set<number>(),identities=new Set<string>(),macs=new Set<string>();
 for(const g of grants){
  if(!g.id||ids.has(g.id)||!g.name.trim()||!g.hubId||!Number.isInteger(g.port)||g.port<1||g.port>4294967295||ports.has(g.port)||!Number.isInteger(g.vlan)||g.vlan<1||g.vlan>4094||!mac(g.mac)||g.modes.length<1||g.modes.some(m=>m!=="l2"&&m!=="l3")||new Set(g.modes).size!==g.modes.length||g.neighborIp!==""&&!ip(g.neighborIp))throw new Error("invalid_grant");
  const ident=g.identity.kind==="directory"?g.identity.sid:g.identity.sha256;
  if(g.identity.kind==="directory"&&!/^S-1-(?:\d+-)*\d+$/.test(ident)&&!isLocalPasswordSubject(ident)||g.identity.kind==="certificate"&&(!/^[a-f0-9]{64}$/.test(ident)||!Array.isArray(g.identity.der)||g.identity.der.length<1||g.identity.der.length>8192||g.identity.der.some(b=>!Number.isInteger(b)||b<0||b>255)))throw new Error("invalid_identity");
  const identityKey=JSON.stringify([g.identity.kind,g.hubId,ident]),macKey=JSON.stringify([g.hubId,g.vlan,g.mac.toLowerCase()]);if(identities.has(identityKey)||macs.has(macKey))throw new Error("duplicate_identity_or_mac");
  ids.add(g.id);ports.add(g.port);identities.add(identityKey);macs.add(macKey);
 }
 const grantsById=new Map(grants.map(g=>[g.id,g]));
 if(router){if(!router.id||!router.hubId||!Number.isInteger(router.port)||router.port<1||router.port>4294967295||ports.has(router.port)||!Number.isInteger(router.vlan)||router.vlan<1||router.vlan>4094||!mac(router.mac)||!ip(router.address)||!ip(router.network)||!Number.isInteger(router.prefix)||router.prefix<1||router.prefix>32||!Number.isInteger(router.mtu)||router.mtu<576||router.mtu>9000||macs.has(JSON.stringify([router.hubId,router.vlan,router.mac.toLowerCase()])))throw new Error("invalid_router");}
 const ruleKeys=new Set<string>();const portRules=rules.map(rule=>{
  const f=rule.from==="router"?router:grantsById.get(rule.from),to=rule.to==="router"?router:grantsById.get(rule.to);const key=JSON.stringify([rule.from,rule.to]);
  if(!f||!to||rule.from===rule.to||f.hubId!==to.hubId||f.vlan!==to.vlan||ruleKeys.has(key))throw new Error("invalid_rule");ruleKeys.add(key);return {organizationId,hubId:f.hubId,fromPort:f.port,toPort:to.port};
 });
 for(const g of grants.filter(g=>g.modes.includes("l3"))){
  if(!router||g.hubId!==router.hubId||g.vlan!==router.vlan)throw new Error("unsupported_multihub_router");
  if(!g.neighborIp)throw new Error("missing_l3_neighbor");
  if(!ruleKeys.has(JSON.stringify([g.id,"router"]))||!ruleKeys.has(JSON.stringify(["router",g.id])))throw new Error("missing_l3_explicit_rules");
 }
 const neighbors=router?grants.filter(g=>g.hubId===router.hubId&&g.vlan===router.vlan&&g.neighborIp).map(g=>({address:g.neighborIp,mac:bytes(g.mac)})):[];
 if(new Set(neighbors.map(n=>n.address)).size!==neighbors.length)throw new Error("duplicate_neighbor_ip");
 return {
  bindings:grants.filter(g=>g.identity.kind==="certificate").map(g=>({certificateDer:(g.identity as Extract<GrantDraft["identity"],{kind:"certificate"}>).der,organizationId,hubId:g.hubId,portId:g.port,vlanId:g.vlan,sourceMac:bytes(g.mac),maxUnicastFramesPerSecond:null})),
  subjectBindings:grants.filter(g=>g.identity.kind==="directory").map(g=>({organizationId,subjectSid:(g.identity as Extract<GrantDraft["identity"],{kind:"directory"}>).sid,hubId:g.hubId,portId:g.port,vlanId:g.vlan,sourceMac:bytes(g.mac),allowedModes:g.modes})),
  certificateModeGrants:grants.filter(g=>g.identity.kind==="certificate").map(g=>({hubId:g.hubId,certificateSha256:(g.identity as Extract<GrantDraft["identity"],{kind:"certificate"}>).sha256,allowedModes:g.modes})),
  rules:portRules,router:router?{interfaces:[{id:router.id,hubId:router.hubId,portId:router.port,vlanId:router.vlan,address:router.address,network:router.network,prefix:router.prefix,mac:bytes(router.mac),mtu:router.mtu,neighbors}],permits:[],clientNetworks:[]}:null,
 };
}
