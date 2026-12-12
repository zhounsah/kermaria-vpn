import { test } from "node:test";
import assert from "node:assert/strict";
import { canDeactivateTunnel, changeTunnelRuntime, readTunnelRuntime } from "../src/siteToSiteApi.ts";

const oldHash = "a".repeat(64);
const observed = { tunnelId: "fixture", configurationSha256: oldHash, state: "unavailable" };
const stopped = { available: true, engineState: "stopped", tunnels: [observed] };

test("a stopped Windows engine permits withdrawal of its unavailable intent", async () => {
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url, options) => {
      if (url === "/api/v1/site-to-site/runtime?organizationId=org") {
        assert.equal(options.method, undefined);
        return Response.json(stopped);
      }
      assert.equal(url, "/api/v1/site-to-site/runtime/fixture/deactivate");
      assert.deepEqual(JSON.parse(options.body), { organizationId: "org", configurationSha256: oldHash });
      return Response.json({ accepted: true });
    };
    const snapshot = await readTunnelRuntime("", "org");
    const intent = snapshot.tunnels[0];
    assert.equal(canDeactivateTunnel(snapshot, intent), true);
    await changeTunnelRuntime("", "org", intent.tunnelId, intent.configurationSha256, "deactivate", "Retrait");
  } finally { globalThis.fetch = originalFetch; }
});

test("withdrawal requires an available observation and an identified revision", () => {
  for (const state of ["negotiating", "established", "partial"]) {
    assert.equal(canDeactivateTunnel({ ...stopped, engineState: "running" }, { ...observed, state }), true);
  }
  assert.equal(canDeactivateTunnel(stopped, { ...observed, state: "inactive" }), false);
  assert.equal(canDeactivateTunnel({ ...stopped, engineState: "running" }, observed), false);
  assert.equal(canDeactivateTunnel({ ...stopped, available: false }, observed), false);
  assert.equal(canDeactivateTunnel(undefined, observed), false);
  assert.equal(canDeactivateTunnel(stopped, { ...observed, configurationSha256: null }), false);
  assert.equal(canDeactivateTunnel(stopped, undefined), false);
});
