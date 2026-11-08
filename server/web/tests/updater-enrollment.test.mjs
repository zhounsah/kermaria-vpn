import test from "node:test";
import assert from "node:assert/strict";
import { UpdateRequests, UpdateRequestError, listUpdaterEnrollments, eligibleUpdaterClients } from "../src/updateApi.ts";
const json = (body, status = 200) => new Response(JSON.stringify(body), {status});
const requestId = "11111111-1111-4111-8111-111111111111";

test("enrôlement candidat : scope explicite sans accepter une autre organisation", async t => {
  const old=globalThis.fetch; t.after(()=>globalThis.fetch=old);
  globalThis.fetch=async()=>json({mode:"PREPRODUCTION_CANDIDATE",organization:"org",enrollments:[]});
  assert.deepEqual(await listUpdaterEnrollments("org"),[]);
  globalThis.fetch=async()=>json({mode:"PREPRODUCTION_CANDIDATE",organization:"autre",enrollments:[]});
  await assert.rejects(listUpdaterEnrollments("org"),/unexpected/);
});

test("liste : seuls les états du contrat sont affichables", async t => {
  const old = globalThis.fetch; t.after(() => globalThis.fetch = old);
  const entries = ["pending", "approved", "revoked"].map((status, i) => ({clientId:`c${i}`,requestId:`11111111-1111-4111-8111-11111111111${i}`,status}));
  globalThis.fetch = async (url, options) => { assert.equal(url, "/api/v1/updates/enrollments"); assert.equal(options.cache, "no-store"); return json({mode:"LAB_ONLY",organization:"org",enrollments:entries}); };
  assert.deepEqual(await listUpdaterEnrollments("org"), entries);
  entries[0].status = "connected"; await assert.rejects(listUpdaterEnrollments("org"), /unexpected/);
  globalThis.fetch = async () => json({}, 503); await assert.rejects(listUpdaterEnrollments("org"), e => e instanceof UpdateRequestError && e.status === 503);
});

test("mutations : contrat, CSRF, refus et reprise idempotente", async t => {
  const old = globalThis.fetch; t.after(() => globalThis.fetch = old);
  const calls = []; let status = 403;
  globalThis.fetch = async (url, options) => { calls.push({url, options}); return json({}, status); };
  const api = new UpdateRequests("csrf", "org");
  const request = () => api.enrollmentMutation("request", requestId, {clientId:"client-1",csrDerBase64:"AQID"}, "motif test");
  for (const code of [403,409,503]) { status = code; await assert.rejects(request(), e => e instanceof UpdateRequestError && e.status === code); }
  status = 201; await request();
  const key = calls[0].options.headers["Idempotency-Key"];
  assert.match(key, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  for (const call of calls) { assert.equal(call.url,"/api/v1/updates/enrollments/requests"); assert.equal(call.options.headers["X-KVPN-CSRF"],"csrf"); assert.equal(call.options.headers["X-Action-Reason"],"motif test"); assert.equal(call.options.headers["Idempotency-Key"],key); assert.deepEqual(JSON.parse(call.options.body),{clientId:"client-1",requestId,csrDerBase64:"AQID"}); }
  await api.enrollmentMutation("approve", requestId, {certificateDerBase64:"BAUG"}, "motif test");
  await api.enrollmentMutation("revoke", requestId, null, "motif test");
  assert.equal(calls[4].url,`/api/v1/updates/enrollments/${requestId}/approve`); assert.deepEqual(JSON.parse(calls[4].options.body),{certificateDerBase64:"BAUG"});
  assert.equal(calls[5].url,`/api/v1/updates/enrollments/${requestId}/revoke`); assert.deepEqual(JSON.parse(calls[5].options.body),{});
  assert.notEqual(calls[4].options.headers["Idempotency-Key"],key);
  await assert.rejects(api.enrollmentMutation("approve", requestId, {certificateDerBase64:"non base64"}, "motif test"), /invalid/);
  assert.equal(calls.length,6);
});

test("approbation et révocation : les refus serveur restent des erreurs", async t => {
  const old = globalThis.fetch; t.after(() => globalThis.fetch = old);
  const api = new UpdateRequests("csrf", "org");
  for (const action of ["approve", "revoke"]) {
    for (const code of [403, 409, 503]) {
      globalThis.fetch = async () => json({}, code);
      await assert.rejects(api.enrollmentMutation(action, requestId, action === "approve" ? {certificateDerBase64:"BAUG"} : null, "motif test"), e => e instanceof UpdateRequestError && e.status === code);
    }
  }
});

test("cibles updater : seuls les clients approuvés sans ambiguïté sont proposés", () => {
  const entry = (clientId, status) => ({clientId, requestId: crypto.randomUUID(), status});
  assert.deepEqual(eligibleUpdaterClients([entry("a", "approved"), entry("b", "pending"), entry("c", "revoked"), entry("d", "approved"), entry("d", "approved")]), ["a"]);
});

test("liste : refuse une autre organisation", async t => {
  const old = globalThis.fetch; t.after(() => globalThis.fetch = old);
  globalThis.fetch = async () => json({mode:"LAB_ONLY", organization:"autre", enrollments:[]});
  await assert.rejects(listUpdaterEnrollments("org"), /unexpected/);
});
