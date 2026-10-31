import test from "node:test";
import assert from "node:assert/strict";
import { createHub, loadDashboard } from "../src/api.ts";

const json = value => new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } });

test("lit uniquement un état moteur indisponible et des hubs simulés", async t => {
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  globalThis.fetch = async url => {
    if (url.endsWith("/health")) return json({ mode: "LAB_ONLY", engineState: "unavailable" });
    if (url.endsWith("/hubs")) return json({ organization: "org-lab", hubs: [] });
    return json({ entries: [] });
  };
  assert.deepEqual(await loadDashboard("test-token"), { organization: "org-lab", hubs: [], audit: [], engine: null });
  globalThis.fetch = async () => json({ mode: "LAB_ONLY", engineState: "connected" });
  await assert.rejects(loadDashboard("test-token"), /unexpected/);
});

test("signale un jeton refusé", async t => {
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  globalThis.fetch = async () => new Response("", { status: 401 });
  await assert.rejects(loadDashboard("invalid-token"), /unauthorized/);
});

test("transmet motif et idempotence sans organisation choisie par le client", async t => {
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  let request;
  globalThis.fetch = async (url, options) => { request = { url, ...options }; return new Response("", { status: 201 }); };
  await createHub("test-token", "hub-a", "Hub A", "test lab");
  assert.equal(request.url, "/api/v1/hubs");
  assert.deepEqual(JSON.parse(request.body), { id: "hub-a", name: "Hub A" });
  assert.match(request.headers["Idempotency-Key"], /^[0-9a-f-]{36}$/);
  assert.equal(request.headers["X-Action-Reason"], "test lab");
});

 test("affiche seulement les observations du moteur de la même organisation", async t => {
  const original = globalThis.fetch; t.after(() => { globalThis.fetch = original; });
  const snapshot = {version:1, mode:"LAB_ONLY", organization:"org-lab", engineState:"available", hubs:[], sessions:[]};
  globalThis.fetch = async url => url.endsWith("/health") ? json({mode:"LAB_ONLY",engineState:"available"}) : url.endsWith("/hubs") ? json({organization:"org-lab",hubs:[]}) : url.endsWith("/audit") ? json({entries:[]}) : json(snapshot);
  assert.deepEqual((await loadDashboard("token")).engine, snapshot);
  snapshot.organization = "autre";
  await assert.rejects(loadDashboard("token"), /unexpected/);
});
