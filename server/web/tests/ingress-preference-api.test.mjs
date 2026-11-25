import test from "node:test";
import assert from "node:assert/strict";
import { fetchIngressPreference, updateIngressPreference, IngressPreferenceReadError, IngressPreferenceRefreshRequired } from "../src/ingressPreferenceApi.ts";

const route = "/api/v1/engine-setup/ingress/relay/preference";
const key = "12345678-1234-1234-1234-123456789abc";
const state = () => ({ scope: "a".repeat(64), allowedBackendIds: ["first", "second"], revision: 1, preferredBackendId: "first" });
const reply = (value, status = 200) => Response.json(value, { status });
const update = (s = state(), target = "second", k = key, reason = "motif é", signal) => updateIngressPreference("token", s, target, k, reason, signal);

test("GET sends exact request and validates the complete response", async () => {
  const signal = new AbortController().signal;
  let call;
  globalThis.fetch = async (url, options) => { call = { url, options }; return reply(state()); };
  assert.deepEqual(await fetchIngressPreference("token", signal), state());
  assert.deepEqual(call, { url: route, options: { method: "GET", credentials: "same-origin", cache: "no-store", headers: { Authorization: "Bearer token" }, signal } });
  globalThis.fetch = async () => reply({ ...state(), revision: 0, preferredBackendId: null });
  assert.equal((await fetchIngressPreference("")).revision, 0);
  const bad = [null, [], { ...state(), extra: true }, (({ scope, ...rest }) => rest)(state()),
    ...[{scope:"A".repeat(64)}, {scope:"a".repeat(63)}, {revision:-1}, {revision:1.5}, {revision:Number.MAX_SAFE_INTEGER+1},
      {revision:0}, {preferredBackendId:null}, {preferredBackendId:"missing"}, {allowedBackendIds:[]},
      {allowedBackendIds:["first", "first"]}, {allowedBackendIds:["first", " "]}, {allowedBackendIds:["first", "x\n"]},
      {allowedBackendIds:["first", "x".repeat(129)]}, {allowedBackendIds:Array.from({length:33}, (_, i) => String(i))}].map(v => ({...state(), ...v}))];
  for (const value of bad) {
    globalThis.fetch = async () => reply(value);
    await assert.rejects(fetchIngressPreference(""), e => e instanceof IngressPreferenceReadError && e.code === "invalid_ingress_preference_status");
  }
});

test("GET reports server, HTTP, malformed and transport errors without retries", async () => {
  for (const [respond, code] of [[() => reply({reason:"dynamic_preference_not_configured",error:"dynamic_preference_not_configured"},409), "dynamic_preference_not_configured"],
    [() => reply({reason:"ingress_ownership_missing",error:"ingress_ownership_missing"},409), "ingress_ownership_missing"],
    [() => reply({error:"secret"},403), "http_403"], [() => reply({error:"unsafe detail!"},500), "http_500"],
    [() => new Response("{", {status:200}), "invalid_ingress_preference_status"], [() => { throw new Error("network"); }, "network_error"]]) {
    let calls = 0; globalThis.fetch = async () => { calls++; return respond(); };
    await assert.rejects(fetchIngressPreference(""), e => e instanceof IngressPreferenceReadError && e.code === code);
    assert.equal(calls, 1);
  }
});

test("backend IDs follow .NET whitespace, control and UTF-16 length rules", async () => {
  for (const value of ["\ufeff", "😀".repeat(64), "a\u00a0"]) {
    const s = { ...state(), allowedBackendIds:[value], preferredBackendId:value };
    globalThis.fetch = async () => reply(s);
    assert.deepEqual(await fetchIngressPreference(""), s);
  }
  for (const value of ["\u00a0\u1680\u2007\u2028\u3000", "\u0085", "a\u009f", "a\uD800", "😀".repeat(65)]) {
    const s = { ...state(), allowedBackendIds:[value], preferredBackendId:value };
    globalThis.fetch = async () => reply(s);
    await assert.rejects(fetchIngressPreference(""), e => e instanceof IngressPreferenceReadError && e.code === "invalid_ingress_preference_status");
  }
});

test("PUT sends the reviewed scope and revision, target, key and encoded audit reason", async () => {
  const signal = new AbortController().signal;
  let call;
  globalThis.fetch = async (url, options) => { call = { url, options }; return reply({ ...state(), revision:2, preferredBackendId:"second" }); };
  assert.equal((await update(state(), "second", key, "motif é", signal)).revision, 2);
  assert.equal(call.url, route);
  assert.deepEqual(call.options, { method:"PUT", credentials:"same-origin", cache:"no-store", signal,
    headers:{ Authorization:"Bearer token", "Content-Type":"application/json", "X-Change-Reason":encodeURIComponent("motif é"), "X-Change-Reason-Encoding":"uri-component" },
    body:JSON.stringify({baseRevision:1, preferredBackendId:"second", key, expectedScope:"a".repeat(64)}) });
  globalThis.fetch = async () => reply({ ...state(), revision:1, preferredBackendId:"first" });
  assert.equal((await update({ ...state(), revision:0, preferredBackendId:null }, "first")).revision, 1);
});

test("invalid reviewed state, target, revision, key and reason never send", async () => {
  let calls = 0; globalThis.fetch = async () => { calls++; return reply(state()); };
  for (const args of [[{...state(),scope:"bad"}], [{...state(),revision:Number.MAX_SAFE_INTEGER}], [state(),"missing"],
    [state(),"second",key.toUpperCase()], [state(),"second","00000000-0000-0000-0000-000000000000"],
    [state(),"second",key,"  "], [state(),"second",key,"bad\n"], [state(),"second",key,"a".repeat(1025)]]) await assert.rejects(update(...args));
  assert.equal(calls, 0);
});

test("PUT conflicts and unverified results require refresh and never retry", async () => {
  const good = { ...state(), revision:2, preferredBackendId:"second" };
  const cases = [[() => reply({},409),"conflict"], [() => reply({},503),"uncertain"],
    [() => { throw new Error("network"); },"uncertain"], [() => new Response("{",{status:200}),"uncertain"],
    ...[{...good,scope:"b".repeat(64)}, {...good,revision:3}, {...good,preferredBackendId:"first"},
      {...good,allowedBackendIds:["second","first"]}, {...good,allowedBackendIds:["first","second","third"]}, {...good,extra:true}].map(v => [() => reply(v),"uncertain"])];
  for (const [respond, kind] of cases) {
    let calls = 0; globalThis.fetch = async () => { calls++; return respond(); };
    await assert.rejects(update(), e => e instanceof IngressPreferenceRefreshRequired && e.requiresFreshGet && e.kind === kind);
    assert.equal(calls, 1);
  }
});

test("PUT compares against an immutable snapshot of the review", async () => {
  const reviewed = state();
  globalThis.fetch = async () => { reviewed.allowedBackendIds.reverse(); reviewed.scope = "b".repeat(64); return reply({ ...state(), revision:2, preferredBackendId:"second" }); };
  assert.equal((await update(reviewed)).scope, "a".repeat(64));
});
