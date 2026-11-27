import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { createServer } from "vite";

const playwright = process.env.KVP_PLAYWRIGHT_MODULE;
test("hub session statistics follow engine observations and report unavailable states", { skip: !playwright, timeout: 30000 }, async t => {
  const { chromium } = await import(pathToFileURL(playwright).href);
  const vite = await createServer({ logLevel: "silent", server: { host: "127.0.0.1", port: 0 }, plugins: [{
    name: "hub-session-test", resolveId(id) { if (id === "virtual:hub-session-test") return "\0hub-session-test"; },
    load(id) { if (id === "\0hub-session-test") return `import React from 'react'; import { createRoot } from 'react-dom/client';
      import { LanguageProvider, useLanguage } from '/src/i18n.tsx'; import HubAccessManager from '/src/HubAccessManager.tsx';
      function App() { const { setLanguage } = useLanguage(); return React.createElement(React.Fragment, null,
        React.createElement('button', {onClick: () => setLanguage('en')}, 'English'),
        React.createElement(HubAccessManager, {organizationId:'org', hubId:'hub', view:'sessions', disabled:false})); }
      createRoot(document.getElementById('root')).render(React.createElement(LanguageProvider, null, React.createElement(App)));`; },
    configureServer(server) { server.middlewares.use("/hub-session-test", async (_req, res) => {
      const html = await server.transformIndexHtml("/hub-session-test", '<html><head><title>Hub sessions</title></head><body><div id="root"></div><script type="module" src="/@id/virtual:hub-session-test"></script></body></html>');
      res.setHeader("Content-Type", "text/html"); res.end(html);
    }); }
  }] });
  await vite.listen();
  const browser = await chromium.launch({ headless: true, executablePath: process.env.KVP_BROWSER_EXE });
  t.after(async () => { await browser.close(); await vite.close(); });
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  let state = "observed";
  const session = (portId, layer) => ({ hubId: "hub", portId, generation: String(portId).repeat(32), state: "admitted", certificateThumbprint: null,
    identity_type: "directory", directory_subject_id: `local:${String(portId).repeat(32)}`, certificate_sha256: null, layer });
  await page.route("**/api/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/sessions")) {
      if (state === "unconfigured") return route.fulfill({ status: 503, json: { available: false, reason: "unconfigured" } });
      if (state === "unreachable") return route.fulfill({ status: 503, json: { available: false, reason: "unreachable" } });
      const sessions = state === "empty" ? [] : state === "invalid" ? [session(1, "bad")]
        : state === "legacy" ? [{ hubId: "hub", portId: 3, generation: "3".repeat(32), state: "connected", certificateThumbprint: "a".repeat(64) }]
        : [session(1, "L2"), session(2, "L3")];
      return route.fulfill({ json: { available: true, source: "engine", revision: "1", sessions } });
    }
    if (path.endsWith("/identities")) return route.fulfill({ json: { schemaVersion: 1, revision: 1, groups: [], users: [] } });
    return route.fulfill({ status: 503, json: { available: false } });
  });
  await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/hub-session-test`);
  const stats = page.getByRole("region", { name: "Statistiques des sessions observées" });
  await stats.waitFor();
  assert.match(await stats.innerText(), /Sessions observées\s+2/);
  assert.match(await stats.innerText(), /L2\s+1/);
  assert.match(await stats.innerText(), /L3\s+1/);
  assert.ok(await stats.locator("time").getAttribute("datetime"));
  state = "unconfigured";
  await page.getByRole("button", { name: "Actualiser les sessions" }).click();
  await page.getByText("Moteur non configuré : les sessions sont indisponibles.").waitFor();
  assert.equal(await stats.count(), 0);
  await page.getByRole("button", { name: "English" }).click();
  state = "unreachable";
  await page.getByRole("button", { name: "Refresh sessions" }).click();
  await page.getByText("Engine unreachable or invalid response: sessions unavailable.").waitFor();
  state = "invalid";
  await page.getByRole("button", { name: "Refresh sessions" }).click();
  await page.getByText("Session unavailable. The engine returned an incompatible response.").waitFor();
  assert.equal(await page.getByRole("region", { name: "Observed session statistics" }).count(), 0);
  state = "legacy";
  await page.getByRole("button", { name: "Refresh sessions" }).click();
  await page.getByText("Mode unspecified").waitFor();
  state = "empty";
  await page.getByRole("button", { name: "Refresh sessions" }).click();
  const englishStats = page.getByRole("region", { name: "Observed session statistics" });
  await englishStats.waitFor();
  assert.match(await englishStats.innerText(), /Observed sessions\s+0/);
  await page.getByText("The engine reports no sessions.").waitFor();
  assert.deepEqual(errors, []);
});
