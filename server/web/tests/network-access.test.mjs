import test from "node:test";
import assert from "node:assert/strict";
import { NetworkAccessRequests, validateNetworkAccess } from "../src/networkAccessApi.ts";

const configuration = () => ({ revision: 4, networks: [{ id: "n1", name: "Réseau", vlanId: 100, prefixIPv4: "10.10.0.0/16" }], profiles: [{ id: "p1", name: "Profil", allNetworks: false, networkIds: ["n1"] }], assignments: [{ clientId: "c1", certificateSha256: "a".repeat(64), profileId: "p1" }] });
const json = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });

test("lecture vide réelle et indisponibilité HTTP", async t => {
  const old = globalThis.fetch; t.after(() => { globalThis.fetch = old; });
  let request;
  globalThis.fetch = async (url, options) => { request = { url, options }; return json({ revision: 0, networks: [], profiles: [], assignments: [], status: "unavailable_unconfigured" }); };
  const api = new NetworkAccessRequests("csrf");
  assert.deepEqual(await api.read(), { revision: 0, networks: [], profiles: [], assignments: [], status: "unavailable_unconfigured" });
  assert.equal(request.url, "/api/v1/network-access/configuration");
  assert.equal(request.options.credentials, "same-origin");
  globalThis.fetch = async () => json({ status: "unavailable_unconfigured" }, 503);
  await assert.rejects(api.read(), /indisponible/);
});

test("PUT exact, CSRF, rejeu stable après erreur réseau et nouvelle clé après modification", async t => {
  const old = globalThis.fetch; t.after(() => { globalThis.fetch = old; });
  const calls = []; let fail = true;
  globalThis.fetch = async (url, options) => { calls.push({ url, options }); if (fail) { fail = false; throw new TypeError("réseau"); } return json({ ...JSON.parse(options.body), revision: 5, status: "configured_not_applied" }); };
  const api = new NetworkAccessRequests("csrf-token"), input = configuration();
  await assert.rejects(api.save(input, "motif valide"), /réseau/);
  await api.save(input, "motif valide");
  const a = calls[0], b = calls[1];
  assert.equal(a.url, "/api/v1/network-access/configuration");
  assert.equal(a.options.method, "PUT"); assert.equal(a.options.credentials, "same-origin");
  assert.deepEqual(JSON.parse(a.options.body), input);
  assert.deepEqual(a.options.headers, { "Content-Type": "application/json", "X-KVPN-CSRF": "csrf-token", "X-Action-Reason": "motif valide", "Idempotency-Key": a.options.headers["Idempotency-Key"] });
  assert.match(a.options.headers["Idempotency-Key"], /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i);
  assert.equal(a.options.headers["Idempotency-Key"], b.options.headers["Idempotency-Key"]);
  await api.save({ ...input, profiles: [{ ...input.profiles[0], allNetworks: true, networkIds: [] }] }, "motif modifié");
  assert.notEqual(calls[2].options.headers["Idempotency-Key"], b.options.headers["Idempotency-Key"]);
  assert.deepEqual(JSON.parse(calls[2].options.body).profiles[0], { id: "p1", name: "Profil", allNetworks: true, networkIds: [] });
});

test("changement puis retour au formulaire invalide la clé après échec", async t => {
  const old = globalThis.fetch; t.after(() => { globalThis.fetch = old; });
  const keys = []; globalThis.fetch = async (_url, options) => { keys.push(options.headers["Idempotency-Key"]); throw new TypeError("réseau"); };
  const api = new NetworkAccessRequests("csrf");
  await assert.rejects(api.save(configuration(), "motif")); api.invalidate();
  await assert.rejects(api.save(configuration(), "motif"));
  assert.notEqual(keys[0], keys[1]);
});

test("champs invalides refusés avant fetch", async t => {
  const old = globalThis.fetch; t.after(() => { globalThis.fetch = old; }); let calls = 0;
  globalThis.fetch = async () => { calls++; throw new Error("inattendu"); };
  const api = new NetworkAccessRequests("csrf");
  for (const prefixIPv4 of ["0.0.0.0/0", "10.0.0.1/24", "8.8.8.0/24", "192.168.01.0/24"]) {
    const c = configuration(); c.networks[0].prefixIPv4 = prefixIPv4;
    assert.ok(validateNetworkAccess(c)); await assert.rejects(api.save(c, "motif"));
  }
  for (const change of [c => c.networks[0].vlanId = 4095, c => c.assignments[0].certificateSha256 = "abc", c => c.profiles[0].allNetworks = true, c => c.assignments[0].profileId = "absent", c => c.networks.push({ id: "n2", name: "Autre", vlanId: 101, prefixIPv4: "10.10.1.0/24" })]) {
    const c = configuration(); change(c); await assert.rejects(api.save(c, "motif"));
  }
  await assert.rejects(api.save(configuration(), "x")); assert.equal(calls, 0);
});

test("réponse inattendue et conflit explicites", async t => {
  const old = globalThis.fetch; t.after(() => { globalThis.fetch = old; });
  const api = new NetworkAccessRequests("csrf");
  globalThis.fetch = async () => json({}, 409); await assert.rejects(api.save(configuration(), "motif"), /Conflit/);
  globalThis.fetch = async () => json({ ...configuration(), revision: 5, status: "applied" }); await assert.rejects(api.save(configuration(), "motif"), /invalide/);
});
