import { test } from "node:test";
import assert from "node:assert/strict";
import { parseHubProtocols } from "../src/hubProtocolApi.ts";

const valid = () => ({
  version: 1, mode: "LAB_ONLY", organization: "lab-org",
  source: "verified_signed_policy", policyRevision: "3",
  policySha256: "a".repeat(64),
  hubs: [{
    id: "shared",
    authorizedProtocols: ["kermaria", "wireguard", "ikev2"],
    runtimeVerified: false
  }]
});
test("same hub exposes multiple separately authorized protocols", () => {
  const data = parseHubProtocols(valid(), "lab-org");
  assert.deepEqual(data.hubs[0].authorizedProtocols, ["kermaria", "wireguard", "ikev2"]);
  assert.equal(data.hubs[0].runtimeVerified, false);
});
test("cannot mix another organization into the current view", () => {
  assert.throws(() => parseHubProtocols(valid(), "foreign-org"));
});
test("cannot present policy grants as operational provider readiness", () => {
  assert.throws(() => parseHubProtocols({
    ...valid(), hubs: [{ ...valid().hubs[0], runtimeVerified: true }]
  }, "lab-org"));
});
test("rejects duplicated hub or provider grant", () => {
  const v = valid();
  assert.throws(() => parseHubProtocols({ ...v, hubs: [...v.hubs, ...v.hubs] }, "lab-org"));
  assert.throws(() => parseHubProtocols({
    ...v, hubs: [{ ...v.hubs[0], authorizedProtocols: ["kermaria", "kermaria"] }]
  }, "lab-org"));
});
test("rejects invalid provider, foreign grant and unauthenticated schema", () => {
  assert.throws(() => parseHubProtocols({
    ...valid(), hubs: [{ ...valid().hubs[0], authorizedProtocols: ["pptp"] }]
  }, "lab-org"));
  assert.throws(() => parseHubProtocols({ ...valid(), source: "simulated" }, "lab-org"));
  assert.throws(() => parseHubProtocols({ ...valid(), policyRevision: "00" }, "lab-org"));
  assert.throws(() => parseHubProtocols({ ...valid(), policySha256: "0" }, "lab-org"));
});
test("empty effective grants are not silently converted into a protocol", () => {
  assert.deepEqual(parseHubProtocols({ ...valid(), hubs: [] }, "lab-org").hubs, []);
});