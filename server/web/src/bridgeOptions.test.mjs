import test from "node:test";
import assert from "node:assert/strict";
import { bridgeObserved, parseBridgeOptions } from "./bridgeOptions.ts";

const hash = "a".repeat(64);
const adapter = "11111111-1111-1111-1111-111111111111";
const options = () => ({ organizationId: "org", hubId: "hub", accountRevision: "3", policyRevision: "4", policySha256: hash,
  segments: [{ vlanId: 10, clients: [{ portId: 5, kind: "account", name: "alice" }] }],
  interfaces: [{ interfaceId: adapter, name: "Ethernet", state: "Up" }] });

test("bridge options bind the selected hub and reject ambiguous clients or adapters", () => {
  assert.equal(parseBridgeOptions(options(), "org", "hub").segments[0].clients[0].name, "alice");
  assert.throws(() => parseBridgeOptions(options(), "org", "other"));
  const duplicate = options(); duplicate.segments[0].clients.push({ portId: 5, kind: "account", name: "bob" });
  assert.throws(() => parseBridgeOptions(duplicate, "org", "hub"));
  const badAdapter = options(); badAdapter.interfaces[0].interfaceId = adapter.toUpperCase().replaceAll("1", "A");
  assert.throws(() => parseBridgeOptions(badAdapter, "org", "hub"));
  const largeRevision = options(); largeRevision.policyRevision = "9007199254740992";
  assert.throws(() => parseBridgeOptions(largeRevision, "org", "hub"));
  const reusedPort = options(); reusedPort.segments.push({ vlanId: 20, clients: [{ portId: 5, kind: "account", name: "bob" }] });
  assert.throws(() => parseBridgeOptions(reusedPort, "org", "hub"));
  const existing = options();
  existing.interfaces = [];
  existing.existingBridges = [{ portId: 8, vlanId: 20, interfaceId: adapter, currentInterface: null, trunk: null,
    segments: [{ vlanId: 20, clients: [] }] }];
  assert.equal(parseBridgeOptions(existing, "org", "hub").existingBridges[0].portId, 8);
  existing.existingBridges[0].maxUnicastFramesPerSecond = 1200;
  assert.equal(parseBridgeOptions(existing, "org", "hub").existingBridges[0].maxUnicastFramesPerSecond, 1200);
  for (const invalid of [0, 65537, 1.5, "1200"]) {
    existing.existingBridges[0].maxUnicastFramesPerSecond = invalid;
    assert.throws(() => parseBridgeOptions(existing, "org", "hub"));
  }
  existing.existingBridges[0].maxUnicastFramesPerSecond = null;
  assert.equal(parseBridgeOptions(existing, "org", "hub").existingBridges[0].maxUnicastFramesPerSecond, null);
  existing.existingBridges[0].vlanId = 10;
  assert.throws(() => parseBridgeOptions(existing, "org", "hub"));
});

test("bridge opened requires the verified policy and matching observed bridge revision", () => {
  const target = { organizationId: "org", hubId: "hub", interfaceId: adapter, vlanId: 10, revision: 5, policySha256: hash };
  const policy = { organizationId: "org", observationAvailable: true, applicationState: "applied", policyRevision: "5", policySha256: hash };
  const bridge = { hubId: "hub", interfaceId: adapter, vlanId: 10, portId: 9, state: "open", counters: { policyRevision: "5" } };
  const ports = { available: true, source: "engine_status", organizations: [{ organizationId: "org", state: "observed", data: { bridges: [bridge] } }] };
  assert.equal(bridgeObserved(policy, ports, target), true);
  assert.equal(bridgeObserved({ ...policy, applicationState: "pending" }, ports, target), false);
  assert.equal(bridgeObserved({ ...policy, policySha256: "b".repeat(64) }, ports, target), false);
  assert.equal(bridgeObserved(policy, { ...ports, organizations: [{ organizationId: "org", state: "observed", data: { bridges: [{ ...bridge, state: "blocked" }] } }] }, target), false);
  assert.equal(bridgeObserved(policy, { ...ports, organizations: [{ organizationId: "org", state: "observed", data: { bridges: [{ ...bridge, counters: { policyRevision: "4" } }] } }] }, target), false);
  const trunk = { allowedVlans: [10, 20], nativeVlan: 20 };
  const withTrunk = mode => ({ ...ports, organizations: [{ organizationId: "org", state: "observed", data: { bridges: [{ ...bridge, trunk: mode }] } }] });
  assert.equal(bridgeObserved(policy, withTrunk(trunk), { ...target, trunk }), true);
  assert.equal(bridgeObserved(policy, withTrunk(trunk), target), false);
  assert.equal(bridgeObserved(policy, withTrunk({ ...trunk, nativeVlan: null }), { ...target, trunk }), false);
  assert.equal(bridgeObserved(policy, withTrunk({ ...trunk, allowedVlans: [10, 30] }), { ...target, trunk }), false);
  const removal = { ...target, portId: 9, removed: true };
  const observed = bridges => ({ ...ports, organizations: [{ organizationId: "org", state: "observed", data: { bridges } }] });
  assert.equal(bridgeObserved(policy, observed([]), removal), true);
  assert.equal(bridgeObserved(policy, observed([bridge]), removal), false);
  assert.equal(bridgeObserved(policy, observed([{ ...bridge, interfaceId: "22222222-2222-2222-2222-222222222222" }]), removal), false);
  assert.equal(bridgeObserved(policy, observed([null]), removal), false);
  assert.equal(bridgeObserved({ ...policy, policyRevision: "4" }, observed([]), removal), false);
});
