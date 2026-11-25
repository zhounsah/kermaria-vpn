import test from "node:test";
import assert from "node:assert/strict";
import { fetchCoordination, parseCoordination, coordinationConflict } from "../src/coordinationApi.ts";
const state = role => ({ clusterId: "lab", generation: 1, localNode: "a", peerNode: "b", role, epoch: 1, holder: "a", phase: 2, transfer: "00000000-0000-0000-0000-000000000000" });
const role = n => ({ state: state(n), localPermit: false, decision: { action: "try-reauthorize-local", reason: "fresh-peer-reachable-exclusion-proof-still-required" } });
const fixture = () => ({ scope: "authority-coordination", enabled: true, profile: "ADAPTIVE", clusterId: "lab", generation: 1, localNode: "a", peerNode: "b", preferredNode: "a", autoResumeLocalAuthorities: true, acceptAvailabilityTradeoff: false, localProofListenerRunning: true, peer: { status: "reachable", source: "authenticated-role-heartbeat", observedAt: "2026-11-25T05:33:03Z", ageMs: 257, consecutiveSuccesses: 2, consecutiveFailures: 0 }, configuration: role(1), ingressVip: role(2), auditStatus: "recorded", lastAutomaticResume: null });
test("manual mode carries no fabricated observation", () => {
  assert.deepEqual(parseCoordination({scope:"authority-coordination", enabled:false, profile:"STRICT"}), {scope:"authority-coordination", enabled:false, profile:"STRICT"});
});
test("accepts real contract, missing role, unverifiable role and resume outcome", () => {
  const x = fixture();
  x.configuration = {state:null, localPermit:null, decision:{action:"wait", reason:"local-role-unverifiable"}};
  x.ingressVip = {state:null, localPermit:null, decision:{action:"wait", reason:"role-not-configured"}};
  x.lastAutomaticResume = {operationId:"10929f8f-59df-47d6-9d22-399a67ffcae0", role:2, at:"2026-11-25T05:33:15Z", outcome:"reauthorized-audit-unavailable", epoch:1};
  assert.deepEqual(parseCoordination(x), x);
});
test("rejects malformed topology, status and claims of issued permits", () => {
  for (const change of [x=>x.configuration.state.role=2, x=>x.ingressVip.state.generation=2, x=>x.configuration.state.holder="c", x=>x.peer.status="safe", x=>x.peer.ageMs=-1, x=>x.configuration.localPermit=null, x=>{x.localProofListenerRunning=false;x.configuration.localPermit=true;}, x=>{x.configuration.state.phase=1;x.configuration.localPermit=true;}, x=>x.preferredNode="c", x=>x.auditStatus="ok", x=>x.lastAutomaticResume={operationId:"bad",role:1,at:"bad",outcome:"reauthorized",epoch:1}]) {
    const x=fixture(); change(x); assert.throws(()=>parseCoordination(x), /invalid_coordination/);
  }
});
test("configuration scope and contradictory role observations are distinguished", () => {
  const x=parseCoordination(fixture());
  assert.equal(coordinationConflict(x,{state:state(1),localPermit:false}),"");
  assert.equal(coordinationConflict(x,{state:{...state(1), generation:2},localPermit:false}),"scope_mismatch");
  assert.equal(coordinationConflict(x,{state:state(1),localPermit:true}),"observation_mismatch");
  assert.equal(coordinationConflict(x,{state:{...state(1),epoch:2},localPermit:false}),"observation_mismatch");
  assert.equal(coordinationConflict(x,{state:null,localPermit:false}),"observation_mismatch");
  assert.equal(coordinationConflict(x,null),"");
});
test("rejects heartbeat counters and decisions that contradict the reported status", () => {
  for (const change of [x => x.peer.consecutiveSuccesses = 0, x => x.peer.status = "indeterminate",
    x => x.configuration.decision.action = "retain"]) {
    const x = fixture();
    change(x);
    assert.throws(() => parseCoordination(x), /invalid_coordination/);
  }
});
test("optional Zabbix advisory validates each status and assessment without changing permits", () => {
  const x = fixture();
  assert.equal(parseCoordination(x).supervision, undefined);
  x.supervision = null;
  assert.equal(parseCoordination(x).supervision, null);
  for (const [status, assessment, observedAt, ageMs] of [
    ["waiting", "waiting", null, null], ["unavailable", "monitoring-unavailable", null, null],
    ["unavailable", "monitoring-unavailable", "2026-11-25T05:33:03Z", 10],
    ["stale", "monitoring-unavailable", "2026-11-25T05:33:03Z", 10], ["problem", "alert-without-fresh-heartbeat", null, null],
    ...["problem", "ok"].flatMap(status => ["with", "without"].map(freshness => [status, `${status === "problem" ? "alert" : "trigger-ok"}-${freshness}-fresh-heartbeat`, "2026-11-25T05:33:03Z", 10]))
  ]) {
    x.supervision = { source: "zabbix-trigger", status, observedAt, ageMs, advisoryOnly: true, assessment };
    assert.deepEqual(parseCoordination(x), x);
    assert.equal(coordinationConflict(parseCoordination(x), { state: state(1), localPermit: false }), "");
  }
});
test("rejects malformed and contradictory Zabbix advisory fields", () => {
  const good = { source: "zabbix-trigger", status: "problem", observedAt: "2026-11-25T05:33:03Z", ageMs: 10, advisoryOnly: true, assessment: "alert-with-fresh-heartbeat" };
  for (const change of [s => s.source = "other", s => s.advisoryOnly = false, s => s.status = "healthy", s => s.assessment = "waiting", s => s.ageMs = -1, s => s.ageMs = Number.MAX_SAFE_INTEGER + 1, s => s.ageMs = 0.5, s => s.observedAt = "bad", s => s.ageMs = null, s => delete s.ageMs]) {
    const x = fixture(); x.supervision = { ...good }; change(x.supervision);
    assert.throws(() => parseCoordination(x), /invalid_coordination/);
  }
});
test("GET preserves auth and status on compatibility and service failures", async () => {
  const original=globalThis.fetch; let calls=[];
  try {
    for(const status of [404,405,503]) {
      globalThis.fetch=async (url, init)=>{calls.push({url,init});return new Response("{}",{status});};
      await assert.rejects(fetchCoordination("token"),new RegExp(`http_${status}`));
    }
    assert.equal(calls[0].url,"/api/v1/ha/coordination");
    assert.equal(calls[0].init.headers.Authorization,"Bearer token");
    assert.equal(calls[0].init.credentials,"same-origin"); assert.equal(calls[0].init.cache,"no-store");
    globalThis.fetch=async()=>new Response("{",{status:200});
    await assert.rejects(fetchCoordination(""));
  } finally { globalThis.fetch=original; }
});
