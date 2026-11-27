import { isLocalPasswordSubject } from "./passwordSubject.ts";

export type HubSession={hubId:string;portId:number;generation:string;state:"connected"|"admitted";certificateThumbprint:string|null;identity_type?:"directory"|"certificate"|null;directory_subject_id?:string|null;certificate_sha256?:string|null;layer?:"L2"|"L3"|null;local_account_id?:string|null};
export type HubSnapshot={revision:string;sessions:HubSession[]};
const object=(v:unknown):v is Record<string,unknown>=>v!==null&&typeof v==="object"&&!Array.isArray(v);
const nil=(v:unknown)=>v===null||v===undefined;
export function validHubSessionIdentity(item:Record<string,unknown>):boolean{
 if(item.identity_type==="directory")return item.state==="admitted"&&item.certificateThumbprint===null&&item.certificate_sha256===null&&nil(item.local_account_id)&&(item.layer==="L2"||item.layer==="L3")&&typeof item.directory_subject_id==="string"&&item.directory_subject_id.length<=184&&
    (/^S-1-(?:[0-9]+-){1,14}[0-9]+$/.test(item.directory_subject_id)||isLocalPasswordSubject(item.directory_subject_id));
 const legacy=item.state==="connected"&&nil(item.layer);
 const commercial=item.identity_type==="certificate"&&item.state==="admitted"&&(item.layer==="L2"||item.layer==="L3");
 if(!nil(item.local_account_id)&&(!commercial||typeof item.certificate_sha256!=="string"||typeof item.local_account_id!=="string"||!isLocalPasswordSubject(item.local_account_id)))return false;
 return (nil(item.identity_type)||item.identity_type==="certificate")&&(legacy||commercial)&&typeof item.certificateThumbprint==="string"&&/^[0-9a-fA-F]{64}$/.test(item.certificateThumbprint)&&nil(item.directory_subject_id)&&(nil(item.certificate_sha256)||typeof item.certificate_sha256==="string"&&item.certificate_sha256.toLowerCase()===item.certificateThumbprint.toLowerCase());
}
export function parseHubSnapshot(value:unknown,hubId:string):HubSnapshot|null{
 if(!object(value)||value.available!==true||value.source!=="engine"||typeof value.revision!=="string"||!/^[1-9][0-9]*$/.test(value.revision)||!Array.isArray(value.sessions)||value.sessions.length>256)return null;
 const seen=new Set<number>();
 for(const item of value.sessions){if(!object(item)||item.hubId!==hubId||!Number.isSafeInteger(item.portId)||Number(item.portId)<1||Number(item.portId)>4294967295||typeof item.generation!=="string"||!/^[0-9a-f]{32}$/.test(item.generation)||!validHubSessionIdentity(item)||seen.has(item.portId as number))return null;seen.add(item.portId as number);}
 return {revision:value.revision,sessions:value.sessions as HubSession[]};
}
