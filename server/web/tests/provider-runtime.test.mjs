// LAB_ONLY : doubles HTTP et fixtures ; aucune observation de backend natif.
import test from "node:test";
import assert from "node:assert/strict";
import { parseProviderRuntime, readProviderRuntime, runtimeIsFresh } from "../src/providerRuntime.ts";

const fixture = () => ({version:1,mode:"LAB_ONLY",organization:"org-lab",source:"engine",scope:"provider_held_lifecycle",activation:"unavailable",fallback:false,capturedAt:2000,
  runs:[{providerId:"openvpn-lab",hubId:"hub-a",portId:1,generation:"a".repeat(32),policyRevision:3,policySha256:"b".repeat(64),correlationId:"c".repeat(32),phase:"held",observedAt:1000,stopReason:null,backendPid:123,activation:"unavailable"}]});
test("runtime : capture fraîche et observation historique, limites temporelles exactes", () => {
  const v = fixture();
  assert.equal(parseProviderRuntime(v,"org-lab",2000000),v);
  assert.equal(parseProviderRuntime(v,"org-lab",2004999).runs[0].observedAt,1000);
  assert.equal(runtimeIsFresh(v,2005000),false);
  for (const now of [1999999,2005000]) assert.throws(()=>parseProviderRuntime(v,"org-lab",now),/unexpected/);
  v.runs=[]; assert.equal(parseProviderRuntime(v,"org-lab",2000000).runs.length,0);
});
test("runtime : refuse cross-org, Connected, repli, ambiguïtés et précision perdue", () => {
  const corruptions = [v=>v.organization="org-other",v=>v.activation="connected",v=>v.fallback=true,v=>v.source="mock",v=>v.scope="machine",v=>v.extra=true,
    v=>v.runs.push(structuredClone(v.runs[0])),v=>v.runs=[null],v=>v.runs[0].phase="connected",v=>v.runs[0].backendPid=0,v=>v.runs[0].backendPid=null,
    v=>v.runs[0].stopReason="requested",v=>v.runs[0].observedAt=2001,v=>v.runs[0].observedAt=0,v=>v.runs[0].policyRevision=9007199254740992,
    v=>v.runs[0].generation="0".repeat(32),v=>delete v.runs[0].stopReason,v=>v.runs[0].policySha256="secret",v=>v.runs[0].portId=4294967296,
    v=>v.runs[0].extra="x",v=>v.runs[0].correlationId="invalid"];
  for (const mutate of corruptions) { const v=fixture(); mutate(v); assert.throws(()=>parseProviderRuntime(v,"org-lab",2000000),/unexpected/); }
  for (const v of [null,{},[],"x"]) assert.throws(()=>parseProviderRuntime(v,"org-lab",2000000),/unexpected/);
});
test("runtime : conserve Quarantine et ses motifs exacts, sans prétendre un arrêt réussi", () => {
  const v=fixture(), run=v.runs[0]; run.phase="quarantine"; run.stopReason="cleanup_unconfirmed"; run.backendPid=null;
  assert.deepEqual(parseProviderRuntime(v,"org-lab",2000000).runs[0],run);
  run.backendPid=123; assert.throws(()=>parseProviderRuntime(v,"org-lab",2000000),/unexpected/);
  run.backendPid=null; run.stopReason=null; assert.throws(()=>parseProviderRuntime(v,"org-lab",2000000),/unexpected/);
});
test("runtime : GET sans effets, 401/403/503 exacts, no-store et réponse bornée", async t => {
  const original=globalThis.fetch; t.after(()=>globalThis.fetch=original);
  for (const [status,error] of [[401,"unauthorized"],[403,"forbidden"],[503,"runtime_503"],[200,"unexpected"]]) {
    globalThis.fetch=async (url,options)=>{assert.equal(url,"/api/v1/engine/provider-runtime");assert.equal(options.cache,"no-store");assert.equal(options.body,undefined);assert.equal(options.headers,undefined);assert.ok(options.signal);return new Response("{}",{status});};
    await assert.rejects(readProviderRuntime("org-lab"),new RegExp(error));
  }
  globalThis.fetch=async ()=>new Response("x".repeat(131073),{headers:{"Cache-Control":"no-store"}});
  await assert.rejects(readProviderRuntime("org-lab"),/unexpected/);
  const v=fixture();v.capturedAt=Math.floor(Date.now()/1000);
  globalThis.fetch=async ()=>new Response(JSON.stringify(v),{headers:{"Cache-Control":"no-store"}});
  assert.deepEqual(await readProviderRuntime("org-lab"),v);
});
