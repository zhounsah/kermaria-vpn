import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { createServer } from "vite";

const playwright = process.env.KVP_PLAYWRIGHT_MODULE;
test("bridge authoring reviews the exact selection and waits for engine observation", { skip: !playwright, timeout: 30000 }, async t => {
  const { chromium } = await import(pathToFileURL(playwright).href);
  const vite = await createServer({ logLevel: "silent", server: { host: "127.0.0.1", port: 0 }, plugins: [{
    name: "bridge-test", resolveId(id) { if (id === "virtual:bridge-test") return "\0bridge-test"; },
    load(id) { if (id === "\0bridge-test") return `import React from 'react'; import { createRoot } from 'react-dom/client';
      import { LanguageProvider } from '/src/i18n.tsx'; import BridgeStatus from '/src/BridgeStatus.tsx';
      createRoot(document.getElementById('root')).render(React.createElement(LanguageProvider, null,
        React.createElement(BridgeStatus, {organizationId:'org', hubId:'hub'})));`; },
    configureServer(server) { server.middlewares.use("/bridge-test", async (_req, res) => {
      const html = await server.transformIndexHtml("/bridge-test", '<html><head><title>Bridge test</title></head><body><div id="root"></div><script type="module" src="/@id/virtual:bridge-test"></script></body></html>');
      res.setHeader("Content-Type", "text/html"); res.end(html);
    }); }
  }] });
  await vite.listen();
  const browser = await chromium.launch({ headless: true, executablePath: process.env.KVP_BROWSER_EXE });
  t.after(async () => { await browser.close(); await vite.close(); });
  const page = await browser.newPage();
  page.setDefaultTimeout(6000);
  const errors = []; page.on("pageerror", error => errors.push(error.message));
  page.on("console", message => { if (message.type() === "error") errors.push(message.text()); });
  const hash = "a".repeat(64), nextHash = "b".repeat(64), adapter = "11111111-1111-1111-1111-111111111111";
  let prepared, confirmed = false, observed = false;
  await page.route("**/api/**", async route => {
    const path = new URL(route.request().url()).pathname;
    let data;
    if (path.endsWith("/bridge-options")) data = { organizationId: "org", hubId: "hub", accountRevision: "3", policyRevision: "4", policySha256: hash,
      segments: [{ vlanId: 10, clients: [{ portId: 5, kind: "account", name: "alice" }] }], interfaces: [{ interfaceId: adapter, name: "Ethernet", state: "Up" }] };
    else if (path.endsWith("/prepare-current")) { prepared = route.request().postDataJSON(); data = { hubId: "hub", accountRevision: "3", baseRevision: 4,
      changes: [], blockers: [], addedRules: [], removedRules: [], addedBindings: [], managedChanges: null, bridgeChanged: true,
      review: { revision: 5, expiresAt: 2000000000, policySha256: nextHash, confirmationSha256: hash, authorityId: "authority", trustSha256: hash } }; }
    else if (path.endsWith("/local-rights/confirm")) {
      assert.deepEqual(route.request().postDataJSON(), { confirmationSha256: hash, applyToEngine: true });
      confirmed = true;
      data = { policySha256: nextHash, historyPath: "fixture", serverApplication: "pending" };
    }
    else if (path.endsWith("/engine-policy")) data = { organizationId: "org", observationAvailable: true, applicationState: observed ? "applied" : "pending", policyRevision: observed ? "5" : "4", policySha256: observed ? nextHash : hash };
    else if (path.endsWith("/administration/ports")) {
      const bridges = [{ hubId: "hub", portId: 8, vlanId: 20, interfaceId: "22222222-2222-4222-8222-222222222222",
        state: "idle", counters: null }];
      if (observed) bridges.push({ hubId: "hub", portId: 9, vlanId: 10, interfaceId: adapter, state: "open",
        counters: { policyRevision: "5", capturedFrames: "0", injectedFrames: "0", oversizedCaptureRejections: "131",
          deliveryQueue: { policyRevision: "5", full: "31", closed: "7" } } });
      data = { available: true, source: "engine_status", organizations: [{ organizationId: "org", state: "observed", data: { bridges } }] };
    }
    else throw new Error(`Unexpected route ${path}`);
    await route.fulfill({ json: data });
  });
  await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/bridge-test`);
  await page.getByText("En veille, aucun accès rattaché", { exact: false }).waitFor();
  try { await page.getByRole("button", { name: "Créer un pont", exact: true }).click(); }
  catch (error) { throw new Error(`Bridge screen unavailable: ${JSON.stringify(errors)} ${await page.locator("body").innerText()}`, { cause: error }); }
  await page.getByRole("combobox").filter({ has: page.locator('option[value="10"]') }).selectOption("10");
  await page.getByRole("combobox").filter({ has: page.locator(`option[value="${adapter}"]`) }).selectOption(adapter);
  await page.getByRole("checkbox").check();
  await page.getByRole("button", { name: "Préparer", exact: true }).click();
  assert.equal(prepared.expectedPolicySha256, hash);
  assert.deepEqual(prepared.bridge, { hubId: "hub", vlanId: 10, interfaceId: adapter, acknowledgedClientPorts: [5], acknowledgedNetworkConnection: true });
  page.once("dialog", dialog => dialog.dismiss());
  await page.getByRole("button", { name: "Confirmer et appliquer", exact: true }).click();
  assert.equal(confirmed, false, "cancelling the interruption must not publish the bridge");
  page.once("dialog", dialog => dialog.accept());
  await page.getByRole("button", { name: "Confirmer et appliquer", exact: true }).click();
  await page.getByText("Pont en attente de confirmation par le moteur.").waitFor();
  assert.equal(confirmed, true);
  observed = true;
  await page.getByText("Pont ouvert par le moteur pour la politique attendue.").waitFor({ timeout: 8000 });
  await page.getByRole("button", { name: "Actualiser", exact: true }).click();
  await page.getByText("Captures hors limite refusées 131", { exact: false }).waitFor();
  await page.getByText("Rejets vers le pont, file pleine 31", { exact: false }).waitFor();
  await page.getByText("Rejets vers le pont, file fermée 7", { exact: false }).waitFor();
  assert.equal(await page.title(), "Bridge test");
  assert.equal(await page.locator("vite-error-overlay").count(), 0);
  assert.deepEqual(errors, []);
});
