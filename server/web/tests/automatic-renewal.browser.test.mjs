// UI fixture. HTTPS custody and the commercial API are exercised separately.
import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { createServer } from "vite";

const playwright = process.env.KVP_PLAYWRIGHT_MODULE;
test("an administrator can delegate and suspend an eligible authority without policy fields", { skip: !playwright, timeout: 30000 }, async t => {
  const { chromium } = await import(pathToFileURL(playwright).href);
  const vite = await createServer({ logLevel: "silent", server: { host: "127.0.0.1", port: 0 }, plugins: [{
    name: "automatic-renewal-test",
    resolveId(id) { if (id === "virtual:automatic-renewal-test") return "\0automatic-renewal-test"; },
    load(id) {
      if (id !== "\0automatic-renewal-test") return;
      return `import React from 'react';
        import { createRoot } from 'react-dom/client';
        import { LanguageProvider } from '/src/i18n.tsx';
        import AuthorityEngineObservation, { AutomaticRenewalObservation } from '/src/AuthorityEngineObservation.tsx';
        const local = new URLSearchParams(window.location.search).has('local');
        const control = local ? AutomaticRenewalObservation : AuthorityEngineObservation;
        createRoot(document.getElementById('root')).render(React.createElement(LanguageProvider, null,
          React.createElement(control, {organizationId:'fixture-org', ...(local ? {} : {authorityId:'fixture-authority'}), token:''})));`;
    },
    configureServer(server) {
      server.middlewares.use("/renewal-test", async (_request, response) => {
        response.setHeader("Content-Type", "text/html");
        response.end(await server.transformIndexHtml("/renewal-test", '<html><body><div id="root"></div><script type="module" src="/@id/virtual:automatic-renewal-test"></script></body></html>'));
      });
    }
  }] });
  await vite.listen();
  const browser = await chromium.launch({ headless: true, executablePath: process.env.KVP_BROWSER_EXE });
  t.after(async () => { await browser.close(); await vite.close(); });
  const page = await browser.newPage();
  page.setDefaultTimeout(7000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  let state = "not_configured";
  let local = false;
  const submitted = [];
  const scope = { organizationId: "fixture-org", authorityId: "fixture-authority" };
  await page.route("**/api/**", async route => {
    if (!new URL(route.request().url()).pathname.endsWith("/automatic-renewal"))
      return route.fulfill({ status: 503, json: { observationAvailable: false } });
    if (local && route.request().method() === "GET")
      assert.equal(new URL(route.request().url()).searchParams.has("authorityId"), false);
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON();
      submitted.push(body);
      state = body.enabled ? "pending" : "disabled";
    }
    await route.fulfill({ json: { state, canConfigure: !(local && state === "pending"), requiresServiceRestart: local, ...scope } });
  });
  await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/renewal-test`);
  await page.getByText("Non configuré.").waitFor();
  page.once("dialog", dialog => dialog.dismiss());
  await page.getByRole("button", { name: "Activer le renouvellement" }).click();
  assert.deepEqual(submitted, []);
  page.once("dialog", dialog => dialog.accept());
  await page.getByRole("button", { name: "Activer le renouvellement" }).click();
  await page.getByText("Renouvellement en attente de confirmation du moteur.").waitFor();
  await page.getByRole("button", { name: "Désactiver le renouvellement" }).click();
  await page.getByText("Désactivé.").waitFor();
  assert.deepEqual(submitted, [{ ...scope, enabled: true }, { ...scope, enabled: false }]);
  local = true;
  state = "not_configured";
  await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/renewal-test?local`);
  const enable = page.getByRole("button", { name: "Activer le renouvellement" });
  let consent;
  page.once("dialog", async dialog => { consent = dialog.message(); await dialog.dismiss(); });
  await enable.click();
  assert.match(consent, /redémarrage du service VPN/);
  assert.equal(submitted.length, 2);
  page.once("dialog", dialog => dialog.accept());
  await enable.click();
  await page.getByText("Renouvellement en attente de confirmation du moteur.").waitFor();
  assert.equal(await page.getByRole("button", { name: "Désactiver le renouvellement" }).count(), 0);
  assert.deepEqual(submitted[2], { ...scope, enabled: true, acceptServiceRestart: true });
  assert.deepEqual(errors, []);
});
