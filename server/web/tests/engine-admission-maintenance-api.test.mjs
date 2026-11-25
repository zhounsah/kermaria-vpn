import test from "node:test";
import assert from "node:assert/strict";
import { fetchEngineAdmissionMaintenance, updateEngineAdmissionMaintenance, EngineAdmissionMaintenanceRefreshRequired } from "../src/engineAdmissionMaintenanceApi.ts";

const state = () => ({ version: 1, mode: "COMMERCIAL", organization: "Org_1", scope: "a".repeat(64), revision: 4, admission: "open", activeSessions: 3, pendingSessions: 0 });
const key = "12345678-1234-1234-1234-123456789abc";
const reply = (data, status = 200) => Response.json(data, { status });
const update = (s = state(), target = "draining", id = key, reason = "maintenance") => updateEngineAdmissionMaintenance("token", s, target, id, reason);

test("GET validates exact DTO and sends authenticated same-origin request", async () => {
  let call;
  globalThis.fetch = async (url, options) => { call = { url, options }; return reply(state()); };
  assert.deepEqual(await fetchEngineAdmissionMaintenance("token"), state());
  assert.equal(call.url, "/api/v1/engine-setup/admission-maintenance");
  assert.equal(call.options.credentials, "same-origin"); assert.equal(call.options.cache, "no-store");
  assert.equal(call.options.headers.Authorization, "Bearer token");
  const invalid = [null, [], { ...state(), extra: true }, (({ scope, ...rest }) => rest)(state()),
    ...Object.entries({version: 2, mode: "LAB", organization: "é", scope: "A".repeat(64), revision: -1,
      admission: "closed", activeSessions: 0.5, pendingSessions: Number.MAX_SAFE_INTEGER + 1}).map(([k, v]) => ({ ...state(), [k]: v })),
    { ...state(), organization: "a".repeat(65) }, { ...state(), scope: "a".repeat(63) }];
  for (const value of invalid) { globalThis.fetch = async () => reply(value); await assert.rejects(fetchEngineAdmissionMaintenance(""), /invalid_engine_admission_maintenance_status/); }
  globalThis.fetch = async () => reply({error: "denied"}, 403);
  await assert.rejects(fetchEngineAdmissionMaintenance(""), /http_403/);
});

test("PUT carries reviewed scope and revision, opposite target, UUID and encoded audit reason", async () => {
  let call;
  globalThis.fetch = async (url, options) => { call = { url, options }; return reply({ ...state(), revision: 5, admission: "draining" }); };
  assert.equal((await update(state(), "draining", key, "motif é")).revision, 5);
  assert.equal(call.url, "/api/v1/engine-setup/admission-maintenance");
  assert.equal(call.options.method, "PUT"); assert.equal(call.options.credentials, "same-origin"); assert.equal(call.options.cache, "no-store");
  assert.equal(call.options.headers.Authorization, "Bearer token"); assert.equal(call.options.headers["X-Change-Reason"], encodeURIComponent("motif é"));
  assert.equal(call.options.headers["X-Change-Reason-Encoding"], "uri-component");
  assert.deepEqual(JSON.parse(call.options.body), { baseRevision: 4, admission: "draining", key, expectedScope: "a".repeat(64) });
  globalThis.fetch = async () => reply({ ...state(), revision: 5, admission: "open" });
  assert.equal((await update({ ...state(), admission: "draining" }, "open")).admission, "open");
});

test("invalid review, transition, key and audit reason never send", async () => {
  let calls = 0; globalThis.fetch = async () => { calls++; return reply(state()); };
  for (const [s, target, id, reason] of [[{...state(), scope: "bad"}, "draining", key, "ok"],
    [{...state(), revision: Number.MAX_SAFE_INTEGER}, "draining", key, "ok"], [state(), "open", key, "ok"],
    [state(), "closed", key, "ok"], [state(), "draining", key.toUpperCase(), "ok"],
    [state(), "draining", "00000000-0000-0000-0000-000000000000", "ok"], [state(), "draining", key, "  "],
    [state(), "draining", key, "x\n"]]) await assert.rejects(update(s, target, id, reason));
  assert.equal(calls, 0);
});

test("conflict and every unverified outcome require a fresh GET without retries", async () => {
  const good = { ...state(), revision: 5, admission: "draining" };
  const cases = [
    [() => reply({error:"conflict"}, 409), "conflict"], [() => reply({}, 503), "uncertain"],
    [() => { throw new Error("network"); }, "uncertain"], [() => new Response("{", {status:200}), "uncertain"],
    ...[{...good, organization:"other"}, {...good, scope:"b".repeat(64)}, {...good, revision:6},
      {...good, admission:"open"}, {...good, extra:true}].map(value => [() => reply(value), "uncertain"])
  ];
  for (const [respond, kind] of cases) {
    let calls = 0; globalThis.fetch = async () => { calls++; return respond(); };
    await assert.rejects(update(), e => e instanceof EngineAdmissionMaintenanceRefreshRequired && e.requiresFreshGet && e.kind === kind);
    assert.equal(calls, 1);
  }
});
