// LAB_ONLY : client Web réel, API HTTP réelle et moteur double sur loopback.
import assert from "node:assert/strict";
import { loadDashboard, requestProviderPlan, requestProviderConnect } from "../src/api.ts";

const {KVP_TEST_API:base, KVP_TEST_TOKEN:token, KVP_TEST_AUDITOR:auditorToken, KVP_TEST_ORIGIN:origin} = process.env;
assert.ok(base && token && auditorToken && origin);
const nativeFetch = globalThis.fetch;
async function login(secret) {
  const response = await nativeFetch(new URL("/api/v1/admin-session/login", base), {method:"POST", headers:{Authorization:`Bearer ${secret}`, Origin:origin, "X-KVPN-Login":"1"}});
  assert.equal(response.status, 200);
  const {csrf} = await response.json();
  const cookie = response.headers.getSetCookie().find(value => value.startsWith("kvpn_admin_session="))?.split(";")[0];
  assert.ok(csrf && cookie);
  return {csrf, cookie};
}
const admin = await login(token);
const auditor = await login(auditorToken);
globalThis.fetch = (path, options = {}) => nativeFetch(new URL(path, base), {
  ...options, headers: { ...options.headers, Cookie:admin.cookie, Origin:origin }
});
const dashboard = await loadDashboard("LAB_ONLY");
assert.equal(dashboard.organization, "org-lab");
assert.equal(dashboard.providers?.quicObservedSessions, 1);
assert.equal(dashboard.providers?.fallback, false);
assert.equal(dashboard.providers?.providers.find(p => p.id === "quic")?.state, "unavailable");
assert.equal(dashboard.providers?.providers.find(p => p.id === "openvpn")?.state, "unsupported");
assert.ok(!JSON.stringify(dashboard.providers).includes("connected"));
// Lecture distincte du double moteur : elle ne prouve pas l'existence d'un candidat.
const evidenceResponse = await globalThis.fetch("/api/v1/engine/provider-planning-evidence");
assert.equal(evidenceResponse.status, 200);
const evidence = await evidenceResponse.json();
assert.equal(evidence.organization, "org-lab");
assert.equal(evidence.ownershipSnapshot, "unavailable");
assert.equal(evidence.candidate, "unavailable");
assert.equal(evidence.fallback, false);

const reason = "test de laboratoire";
for (const protocol of ["quic", "ikev2", "openvpn", "sstp", "wireguard"]) {
  const input = {providerId:protocol, protocol, layer:"L3", routes:[], dnsSuffixes:[]};
  for (const request of [requestProviderPlan, requestProviderConnect]) {
    const key = crypto.randomUUID();
    assert.equal(await request(admin.csrf, "org-lab", input, reason, key), "unavailable");
    assert.equal(await request(admin.csrf, "org-lab", input, reason, key), "unavailable");
    await assert.rejects(request(admin.csrf, "org-lab", {...input, protocol:"quic", providerId:"different"}, reason, key), /conflict/);
  }
}
const input = {providerId:"quic", protocol:"quic", layer:"L3", routes:[], dnsSuffixes:[]};
const crossActionKey = crypto.randomUUID();
assert.equal(await requestProviderPlan(admin.csrf, "org-lab", input, reason, crossActionKey), "unavailable");
await assert.rejects(requestProviderConnect(admin.csrf, "org-lab", input, reason, crossActionKey), /conflict/);
async function raw(action, session, requestOrigin, csrf, body = input) {
  const headers = {"Content-Type":"application/json", "Idempotency-Key":crypto.randomUUID(), "X-Action-Reason":reason};
  if (session) headers.Cookie = session.cookie;
  if (requestOrigin) headers.Origin = requestOrigin;
  if (csrf) headers["X-KVPN-CSRF"] = csrf;
  return nativeFetch(new URL(`/api/v1/engine/providers/${action}`, base), {method:"POST", headers, body:JSON.stringify(body)});
}
for (const action of ["plan", "connect"]) {
  assert.equal((await raw(action, null, origin, null)).status, 401);
  assert.equal((await raw(action, auditor, origin, auditor.csrf)).status, 403);
  assert.equal((await raw(action, admin, origin, null)).status, 403);
  assert.equal((await raw(action, admin, "http://attacker.invalid", admin.csrf)).status, 403);
  assert.equal((await raw(action, admin, origin, admin.csrf, {...input, organization:"org-other"})).status, 400);
}
const auditResponse = await globalThis.fetch("/api/v1/audit");
assert.equal(auditResponse.status, 200);
const audit = (await auditResponse.json()).entries.join("\n");
for (const expected of ["engine.provider.plan", "engine.provider.connect", "unavailable", "replay_conflict", "forbidden", "admin.session.csrf"]) assert.ok(audit.includes(expected), expected);
assert.ok(!audit.includes(reason));
assert.ok(!audit.includes(token));
console.log("LAB_ONLY Web → API → moteur double : lecture authentifiée ; plan et connexion refusés, sécurité et audit vérifiés");
