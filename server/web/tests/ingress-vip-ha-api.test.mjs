import test from "node:test";
import assert from "node:assert/strict";
import { fetchIngressVip, ingressVipOperations, runIngressVipOperation } from "../src/ingressVipHaApi.ts";
const nil="00000000-0000-0000-0000-000000000000", uuid="12345678-1234-1234-1234-123456789abc";
const state=()=>({clusterId:"lab",generation:1,localNode:"a",peerNode:"b",role:2,epoch:1,holder:"a",phase:1,transfer:nil});
const status=()=>({scope:"ingress-vip",peerListenerRunning:true,journalInitialized:true,state:state(),presence:"absent",localPermit:false,relayAdmissionPublished:false,serviceAddress:"192.0.2.4",prefixLength:24});
const reply=(data,code=200)=>Response.json(data,{status:code});
test("status rejects invalid scope, role, phase, address and inconsistent journal",async()=>{
 for(const v of [{...status(),scope:"configuration-history"},{...status(),state:{...state(),role:1}},{...status(),state:{...state(),phase:5}},{...status(),state:{...state(),phase:3,transfer:nil}},{...status(),journalInitialized:false},{...status(),localPermit:true},{...status(),presence:"unknown"},{...status(),serviceAddress:"256.1.1.1"},{...status(),prefixLength:33}]) {globalThis.fetch=async()=>reply(v); await assert.rejects(fetchIngressVip(""),/invalid_ingress_vip_status/); assert.throws(()=>ingressVipOperations(v));}
 globalThis.fetch=async()=>reply(status()); assert.deepEqual(await fetchIngressVip(""),status());
});
test("actions require listener, permit, journal phase and compatible Windows observation",()=>{
 const s=status(); assert.deepEqual(ingressVipOperations(s),["acquire"]); assert.deepEqual(ingressVipOperations({...s,state:null,journalInitialized:false}),["initialize"]); assert.deepEqual(ingressVipOperations({...s,peerListenerRunning:false}),[]);
 for(const presence of [null,"conflict"]) assert.deepEqual(ingressVipOperations({...s,presence}),[]);
 assert.deepEqual(ingressVipOperations({...s,presence:"present"}),[]); assert.deepEqual(ingressVipOperations({...s,presence:"present",state:{...state(),phase:2}}),["acquire"]);
 assert.deepEqual(ingressVipOperations({...s,state:{...state(),phase:2},localPermit:true}),["release"]); assert.deepEqual(ingressVipOperations({...s,state:{...state(),phase:3,transfer:uuid}}),["finish-release"]);
 assert.deepEqual(ingressVipOperations({...s,state:{...state(),phase:2},localPermit:true,peerListenerRunning:false}),[]);
 assert.deepEqual(ingressVipOperations({...s,state:{...state(),phase:3,transfer:uuid},peerListenerRunning:false}),[]);
});
test("routes retain same-origin authentication, audit and journal transfer; validate transitions",async()=>{
 let call; const s=status(); const fencing={...s,state:{...state(),phase:3,transfer:uuid}};
 globalThis.fetch=async(url,options)=>{call={url,options};return reply({operationId:uuid,state:{...state(),phase:4,holder:"b",epoch:2,transfer:uuid}})};
 await runIngressVipOperation("token","finish-release",fencing,"motif é"); assert.equal(call.url,`/api/v1/ha/ingress-vip/finish-release/${uuid}`); assert.equal(call.options.credentials,"same-origin"); assert.equal(call.options.cache,"no-store"); assert.equal(call.options.headers.Authorization,"Bearer token"); assert.equal(call.options.headers["X-Change-Reason"],encodeURIComponent("motif é"));
 await assert.rejects(runIngressVipOperation("","release",fencing,"motif")); await assert.rejects(runIngressVipOperation("","finish-release",fencing,"\n"));
 for(const result of [{operationId:uuid,state:{...state(),phase:4,holder:"b",epoch:2,transfer:nil}},{operationId:uuid,state:{...state(),phase:4,holder:"b",epoch:2,transfer:"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}},{operationId:uuid,state:{...state(),role:1,phase:4,holder:"b",epoch:2,transfer:uuid}},{operationId:nil,state:{...state(),phase:4,holder:"b",epoch:2,transfer:uuid}}]) {globalThis.fetch=async()=>reply(result);await assert.rejects(runIngressVipOperation("","finish-release",fencing,"motif"),/invalid_ingress_vip_response/);}
 let count=0; globalThis.fetch=async()=>{count++;return reply({error:"refused"},409)}; await assert.rejects(runIngressVipOperation("","acquire",s,"motif"),/refused/); assert.equal(count,1);
});
test("initialize, acquire and release require exact response phases and epochs",async()=>{
 const s=status(), cases=[["initialize",{...s,journalInitialized:false,state:null},state()],["acquire",s,{...state(),phase:2}],["release",{...s,state:{...state(),phase:2},localPermit:true},{...state(),phase:4,epoch:2,holder:"b",transfer:uuid}]];
 for(const [op,st,next] of cases){globalThis.fetch=async()=>reply({operationId:uuid,state:next});assert.deepEqual((await runIngressVipOperation("",op,st,"audit")).state,next);globalThis.fetch=async()=>reply({operationId:uuid,state:{...next,epoch:next.epoch+1}});await assert.rejects(runIngressVipOperation("",op,st,"audit"));}
});
test("acquisition preserves the local transfer or advances to a fresh peer transfer", async () => {
 const local = status();
 const follower = {...local, state:{...state(), holder:"b"}};
 const acquired = (transfer, epoch) => {
   globalThis.fetch = async () => reply({operationId:uuid, state:{...state(), phase:2, transfer, epoch}});
 };
 acquired(uuid, 1);
 await assert.rejects(runIngressVipOperation("", "acquire", local, "audit"), /invalid_ingress_vip_response/);
 acquired(nil, 2);
 await assert.rejects(runIngressVipOperation("", "acquire", follower, "audit"), /invalid_ingress_vip_response/);
 acquired(uuid, 2);
 assert.equal((await runIngressVipOperation("", "acquire", follower, "audit")).state.transfer, uuid);
});

test("VIP observation and transition errors preserve server codes without fallback",async()=>{
 let paths=[]; globalThis.fetch=async(url)=>{paths.push(url);return reply({error:"ingress_vip_observation_unavailable"},503)};
 await assert.rejects(fetchIngressVip(""),/ingress_vip_observation_unavailable/); assert.deepEqual(paths,["/api/v1/ha/ingress-vip"]);
 paths=[]; globalThis.fetch=async(url)=>{paths.push(url);return reply({error:"ingress_vip_transition_refused"},409)};
 await assert.rejects(runIngressVipOperation("","acquire",status(),"audit"),/ingress_vip_transition_refused/); assert.deepEqual(paths,["/api/v1/ha/ingress-vip/acquire"]);
});
