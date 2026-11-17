import {test} from "node:test";
import assert from "node:assert/strict";
import {parseOverviewSessions,parseOverviewPorts,summarizeOverview,readOverview} from "./overviewObservations.ts";

const orgs=["first","second"], unknown={organizationId:"second",state:"unavailable",revision:null,sessions:null};
const session={hubId:"hub",portId:4,generation:"a".repeat(32),state:"admitted",identityType:"directory",layer:"L3"};
const sessionBody=(entries)=>({available:true,source:"effective_engine_sessions",inventoryAvailable:false,organizations:entries});
const portBody=(entries)=>({available:true,source:"engine_status",organizations:entries});
test("partial observations are not global totals and unknown is not zero",()=>{
 const rows=parseOverviewSessions(sessionBody([{organizationId:"first",state:"observed",revision:"1",sessions:[session]},unknown]),orgs);
 assert.deepEqual(summarizeOverview({status:"ready",organizations:rows,receivedAt:"time"},2,o=>o.sessions?.length??0),{kind:"partial",count:1,observed:1,unknown:1});
 const unavailable=parseOverviewSessions(sessionBody([{organizationId:"first",state:"unconfigured",revision:null,sessions:null},unknown]),orgs);
 assert.deepEqual(summarizeOverview({status:"ready",organizations:unavailable,receivedAt:"time"},2,o=>o.sessions?.length??0),{kind:"unknown"});
 assert.deepEqual(summarizeOverview({status:"ready",organizations:[],receivedAt:"time"},0,()=>0),{kind:"unknown"});
});
test("a complete set of observed organizations supports only a point-in-time count",()=>{
 const rows=parseOverviewSessions(sessionBody([{organizationId:"first",state:"observed",revision:"1",sessions:[session]},{organizationId:"second",state:"observed",revision:"2",sessions:[]}]),orgs);
 assert.deepEqual(summarizeOverview({status:"ready",organizations:rows,receivedAt:"time"},2,o=>o.sessions.length),{kind:"complete",count:1,observed:2,unknown:0});
});
test("KVP5 certificate admission and legacy certificate connected remain distinct",()=>{
 const kvp5={...session,identityType:"certificate",state:"admitted",layer:"L2"};
 const legacy={...session,portId:5,identityType:"certificate",state:"connected",layer:null};
 const parse=(sessions)=>parseOverviewSessions(sessionBody([{organizationId:"first",state:"observed",revision:"1",sessions},unknown]),orgs);
 assert.equal(parse([kvp5,legacy])[0].sessions.length,2);
 for(const item of [{...kvp5,identityType:null},{...kvp5,layer:null},{...kvp5,state:"connected"},{...legacy,identityType:"directory"},{...legacy,layer:"L3"}])assert.throws(()=>parse([item]));
});
test("reject missing organizations, invented unknown data and duplicate sessions",()=>{
 const one={organizationId:"first",state:"observed",revision:"1",sessions:[session]};
 assert.throws(()=>parseOverviewSessions(sessionBody([one]),orgs));
 assert.throws(()=>parseOverviewSessions(sessionBody([one,{...unknown,sessions:[]}]),orgs));
 assert.throws(()=>parseOverviewSessions(sessionBody([{...one,sessions:[session,session]},unknown]),orgs));
 assert.throws(()=>parseOverviewSessions({...sessionBody([one,unknown]),inventoryAvailable:true},orgs));
});
test("port admission observations keep unconfigured and unavailable separate",()=>{
 const rows=parseOverviewPorts(portBody([{organizationId:"first",state:"observed",data:{semantics:"engine_policy_admission_not_connectivity",hubs:[{id:"hub",ports:[{id:3,admission:"admitted"},{id:4,admission:"not_admitted"}]}]}},{organizationId:"second",state:"unconfigured",data:null}]),orgs);
 assert.deepEqual(summarizeOverview({status:"ready",organizations:rows,receivedAt:"time"},2,o=>o.data.hubs.flatMap(h=>h.ports).filter(p=>p.admission==="admitted").length),{kind:"partial",count:1,observed:1,unknown:1});
 assert.throws(()=>parseOverviewPorts(portBody([{organizationId:"first",state:"unavailable",data:{hubs:[]}},{organizationId:"second",state:"unconfigured",data:null}]),orgs));
});
test("HTTP errors remain unavailable and authenticated requests retain the token",async()=>{
 const original=globalThis.fetch;let observed;
 try{globalThis.fetch=async (url,options)=>{observed={url,options};return new Response(null,{status:503});};const reading=await readOverview("/api/v1/administration/clients","fixture-token",orgs,parseOverviewSessions,new AbortController().signal);assert.deepEqual(reading,{status:"unavailable"});assert.equal(observed.options.credentials,"same-origin");assert.equal(observed.options.headers.Authorization,"Bearer fixture-token");}finally{globalThis.fetch=original;}
});
