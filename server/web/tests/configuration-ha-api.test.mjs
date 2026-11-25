import test from "node:test";
import assert from "node:assert/strict";
import { fetchConfigurationHa, fetchHaMigrationReview, configurationHaOperations, migrationReviewMatches, runConfigurationHaOperation } from "../src/configurationHaApi.ts";

const nil = "00000000-0000-0000-0000-000000000000";
const uuid = "12345678-1234-1234-1234-123456789abc";
const hash = "a".repeat(64);
const state = () => ({clusterId:"fixture",generation:1,localNode:"a",peerNode:"b",role:1,epoch:1,holder:"a",phase:1,transfer:nil});
const status = () => ({scope:"configuration-history",peerListenerRunning:true,journalInitialized:true,state:state(),localPermit:false,forwardPeerMutations:false,replicateLocalHubAccounts:true,replicationIntervalMs:null,localRevision:7,periodicReplication:null});
const review = () => ({clusterId:"fixture",generation:1,epoch:1,holder:"a",peer:"b",plan:{configurationRevision:7,configurationSha256:hash,accountRevision:3,accountSha256:hash}});
const reply = (body, code=200) => new Response(JSON.stringify(body), {status:code,headers:{"Content-Type":"application/json"}});

test("status is strict on required fields and coherence, permits future fields", async () => {
  for (const value of [ {...status(), scope:"ingress"}, {...status(), localRevision:undefined}, {...status(), replicationIntervalMs:1.5}, {...status(),journalInitialized:false}, {...status(),localPermit:true}, {...status(),state:{...state(),role:2}}, {...status(),state:{...state(),transfer:uuid}}, {...status(),state:{...state(),generation:Number.MAX_SAFE_INTEGER+1}}, {...status(),periodicReplication:{status:"applied",confirmedAt:null,revision:1}} ]) {
    globalThis.fetch = async () => reply(value);
    await assert.rejects(fetchConfigurationHa(""));
    assert.throws(() => configurationHaOperations(value));
  }
  globalThis.fetch = async () => reply({...status(),future:true,state:{...state(),extra:1}});
  assert.equal((await fetchConfigurationHa("")).scope,"configuration-history");
});
test("operations follow phase, listener, live permit and holder", () => {
  const s=status(); const original=structuredClone(s);
  assert.deepEqual(configurationHaOperations(s),["acquire","local-accounts-migration"]);
  assert.deepEqual(s,original);
  assert.deepEqual(configurationHaOperations({...s,peerListenerRunning:false}),[]);
  assert.deepEqual(configurationHaOperations({...s,state:null,journalInitialized:false}),["initialize"]);
  assert.deepEqual(configurationHaOperations({...s,state:{...state(),phase:2},localPermit:true}),["release","confirm-replica"]);
  assert.deepEqual(configurationHaOperations({...s,state:{...state(),phase:3,transfer:uuid}}),["finish-release"]);
  assert.deepEqual(configurationHaOperations({...s,state:{...state(),phase:4,epoch:2,holder:"b",transfer:uuid}}),["acquire","catch-up"]);
  assert.deepEqual(configurationHaOperations({...s,state:{...state(),holder:"b"}}),["acquire","catch-up"]);
});
test("review matches exact authority and revision; migration sends only contract fields", async () => {
  const s=status(), r=review();
  assert.equal(migrationReviewMatches(s,r),true);
  assert.equal(migrationReviewMatches(s,{...r,epoch:2}),false);
  assert.equal(migrationReviewMatches(s,{...r,plan:{...r.plan,configurationRevision:8}}),false);
  assert.equal(migrationReviewMatches({...s,localRevision:8},r),false);
  assert.equal(migrationReviewMatches({...s,localRevision:8,state:{...state(),phase:2}},r),true);
  assert.equal(migrationReviewMatches({...s,localRevision:9,state:{...state(),phase:2}},r),false);
  assert.equal(migrationReviewMatches(s,{...r,plan:{...r.plan,accountSha256:hash.toUpperCase()}}),false);
  let call;
  globalThis.fetch = async (url,options) => { call={url,options}; return reply({operationId:uuid,configurationRevision:8,accountRevision:3,alreadyCommitted:false,archiveRetained:true}); };
  const extended={...r,extra:1,plan:{...r.plan,extra:2}}; const original=structuredClone(extended);
  const result=await runConfigurationHaOperation("token","local-accounts-migration",s,"raison é",extended);
  assert.equal(result.operation,"local-accounts-migration"); assert.deepEqual(JSON.parse(call.options.body),r); assert.deepEqual(extended,original);
  assert.equal(call.options.credentials,"same-origin"); assert.equal(call.options.cache,"no-store"); assert.equal(call.options.headers.Authorization,"Bearer token");
  assert.equal(call.options.headers["X-Change-Reason"],encodeURIComponent("raison é"));
  await assert.rejects(runConfigurationHaOperation("","local-accounts-migration",s,"raison",{...r,epoch:2}));
  globalThis.fetch=async()=>reply({operationId:uuid,configurationRevision:9,accountRevision:3,alreadyCommitted:false,archiveRetained:true});
  await assert.rejects(runConfigurationHaOperation("","local-accounts-migration",s,"audit",r),/invalid_configuration_ha_response/);
});
test("finish-release uses status transfer and rejects forged actions before fetch", async () => {
  let calls=0, path;
  globalThis.fetch=async (url,options) => { calls++; path=url; assert.equal(options.body,undefined); assert.equal(options.headers.Authorization,undefined); return reply({operationId:uuid,state:{...state(),phase:4,epoch:2,holder:"b",transfer:uuid}}); };
  const s={...status(),state:{...state(),phase:3,transfer:uuid}};
  await runConfigurationHaOperation("","finish-release",s,"test");
  assert.equal(path,`/api/v1/ha/configuration/finish-release/${uuid}`);
  await assert.rejects(runConfigurationHaOperation("","release",s,"test"));
  await assert.rejects(runConfigurationHaOperation("","finish-release",{...s,scope:"other"},"test"));
  assert.equal(calls,1);
});
test("each route validates its actual result and never retries a refusal", async () => {
  const s=status(), permit={...s,state:{...state(),phase:2},localPermit:true}, follower={...s,state:{...state(),holder:"b"}};
  for (const [op,st,data] of [["acquire",s,{state:{...state(),phase:2}}],["release",permit,{state:{...state(),phase:4,holder:"b",epoch:2,transfer:uuid}}],["catch-up",follower,{revision:7,sha256:hash,applied:true}],["confirm-replica",permit,{epoch:1,revision:7,sha256:hash,peerHistoryConfirmed:true}]]) {
    globalThis.fetch=async()=>reply({operationId:uuid,...data});
    assert.equal((await runConfigurationHaOperation("",op,st,"audit")).operation,op);
    globalThis.fetch=async()=>reply({operationId:uuid,...data, ...(op === "catch-up" ? {sha256:"bad"} : {operationId:nil})});
    await assert.rejects(runConfigurationHaOperation("",op,st,"audit"));
  }
  let count=0; globalThis.fetch=async()=>{count++;return reply({error:"refused"},409)};
  await assert.rejects(runConfigurationHaOperation("","acquire",s,"audit"),/refused/); assert.equal(count,1);
  globalThis.fetch=async()=>reply({operationId:uuid,state:{...state(),phase:4,holder:"b",epoch:2,transfer:uuid}});
  await assert.rejects(runConfigurationHaOperation("","acquire",s,"audit"));
  globalThis.fetch=async()=>reply({operationId:uuid,epoch:2,revision:7,sha256:hash,peerHistoryConfirmed:true});
  await assert.rejects(runConfigurationHaOperation("","confirm-replica",permit,"audit"));
});
test("review and status GET forward abort signal and do not retry errors", async () => {
  const signal=new AbortController().signal; let calls=0;
  globalThis.fetch=async (url,options)=>{calls++;assert.equal(options.signal,signal);assert.equal(options.headers.Authorization,"Bearer t");return reply(review())};
  assert.deepEqual(await fetchHaMigrationReview("t",signal),review()); assert.equal(calls,1);
  globalThis.fetch=async()=>reply({...review(),generation:-1});
  await assert.rejects(fetchHaMigrationReview(""));
});
