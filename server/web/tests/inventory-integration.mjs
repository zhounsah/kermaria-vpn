// LAB_ONLY: browser data loader against the live API test server and its engine double.
import assert from "node:assert/strict";
import { loadDashboard } from "../src/api.ts";

const base = process.env.KVP_TEST_API;
const token = process.env.KVP_TEST_TOKEN;
const origin = process.env.KVP_TEST_ORIGIN;
assert.ok(base && token && origin);
const nativeFetch = globalThis.fetch;
const login = await nativeFetch(new URL("/api/v1/admin-session/login", base), {method:"POST", headers:{Authorization:`Bearer ${token}`, Origin:origin, "X-KVPN-Login":"1"}});
assert.equal(login.status, 200);
const cookie = login.headers.getSetCookie().find(value => value.startsWith("kvpn_admin_session="))?.split(";")[0];
assert.ok(cookie);
globalThis.fetch = (path, options = {}) => nativeFetch(new URL(path, base), {
  ...options, headers: { ...options.headers, Cookie:cookie, Origin:origin }
});
const dashboard = await loadDashboard("LAB_ONLY");
assert.equal(dashboard.organization, "org-lab");
assert.equal(dashboard.providers?.quicObservedSessions, 1);
assert.equal(dashboard.providers?.fallback, false);
assert.equal(dashboard.providers?.providers.find(p => p.id === "quic")?.state, "unavailable");
assert.equal(dashboard.providers?.providers.find(p => p.id === "openvpn")?.state, "unsupported");
assert.ok(!JSON.stringify(dashboard.providers).includes("connected"));
console.log("LAB_ONLY Web → API → moteur double : inventaire vérifié");
