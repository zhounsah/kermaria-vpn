import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { createServer } from "vite";

const playwright = process.env.KVP_PLAYWRIGHT_MODULE;
test("delete and disable withdraw only the selected account and report observed access", { skip: !playwright, timeout: 30000 }, async t => {
  const { chromium } = await import(pathToFileURL(playwright).href);
  const vite = await createServer({ logLevel: "silent", server: { host: "127.0.0.1", port: 0 }, plugins: [{
    name: "local-revocation-test",
    resolveId(id) { if (id === "virtual:local-revocation-test") return "\0local-revocation-test"; },
    load(id) {
      if (id === "\0local-revocation-test") return `import React from 'react'; import { createRoot } from 'react-dom/client';
        import { LanguageProvider } from '/src/i18n.tsx'; import HubAccessManager from '/src/HubAccessManager.tsx';
        createRoot(document.getElementById('root')).render(React.createElement(LanguageProvider, null,
          React.createElement(HubAccessManager, {organizationId:'org', hubId:'hub', view:'users', disabled:false})));`;
    },
    configureServer(server) { server.middlewares.use("/local-revocation-test", async (_request, response) => {
      response.setHeader("Content-Type", "text/html");
      response.end(await server.transformIndexHtml("/local-revocation-test",
        '<html><head><title>Hub</title></head><body><div id="root"></div><script type="module" src="/@id/virtual:local-revocation-test"></script></body></html>'));
    }); }
  }] });
  await vite.listen();
  const browser = await chromium.launch({ headless: true, executablePath: process.env.KVP_BROWSER_EXE });
  t.after(async () => { await browser.close(); await vite.close(); });
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);

  const policySha256 = "a".repeat(64), confirmationSha256 = "b".repeat(64);
  const account = (username, digit) => ({ username, enabled: true, groupIds: [], allowModes: ["l2"], denyModes: [],
    subjectId: `local:${digit.repeat(32)}`, effective: [{ mode: "l2", allowed: true, sources: [] }] });
  const deleted = account("alice", "1"), disabled = account("bob", "2"), unrelated = account("carol", "3");
  const originals = [deleted, disabled, unrelated];
  let accounts = originals, revision = 1, prepared;
  const observed = new Set([deleted.subjectId, disabled.subjectId]);
  const posted = [], approvals = [], prompts = [];
  page.on("dialog", async dialog => { prompts.push(dialog.message()); await dialog.accept(); });
  await page.route("**/api/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/identities")) return route.fulfill({ json: { schemaVersion: 1, revision: 1, groups: [], users: [] } });
    if (path.endsWith("/local-hub-accounts/org/hub")) {
      if (route.request().method() === "PUT") {
        assert.equal(route.request().headers()["if-match"], String(revision));
        const input = route.request().postDataJSON();
        accounts = input.accounts.map(record => {
          const original = originals.find(item => item.username === record.username);
          return { ...original, enabled: record.enabled, effective: [{ mode: "l2", allowed: record.enabled, sources: [] }] };
        });
        revision++;
      }
      return route.fulfill({ json: { revision: String(revision), accounts, groups: [] } });
    }
    if (path.endsWith("/application")) {
      const differences = [{ subjectId: unrelated.subjectId, username: unrelated.username, mode: "l2", change: "add" }];
      for (const subjectId of observed) {
        if (!accounts.some(item => item.subjectId === subjectId && item.enabled))
          differences.push({ subjectId, username: accounts.find(item => item.subjectId === subjectId)?.username ?? null, mode: "l2", change: "remove" });
      }
      return route.fulfill({ json: { desiredRevision: String(revision), state: "pending", observationState: "observed",
        reason: "signed_rights_differ", policyRevision: "8", policySha256, differences } });
    }
    if (path.endsWith("/policy/recovery"))
      return route.fulfill({ json: { manualReviewRequired: false, operations: [] } });
    if (path.endsWith("/local-rights/prepare-current")) {
      prepared = route.request().postDataJSON();
      posted.push(prepared);
      const subjectId = prepared.revokeLocalSubjectId;
      return route.fulfill({ json: { hubId: "hub", accountRevision: String(revision), baseRevision: 7,
        changes: [{ subjectId, username: null, portId: 10, previousModes: ["l2"], nextModes: [] }],
        blockers: [], removedRules: [{ hubId: "hub", fromPort: 10, toPort: 20 }],
        review: { revision: 8, expiresAt: 1900000000, policySha256, confirmationSha256, authorityId: "authority", trustSha256: "c".repeat(64) } } });
    }
    if (path.endsWith("/local-rights/confirm")) {
      approvals.push(route.request().postDataJSON());
      observed.delete(prepared.revokeLocalSubjectId);
      if (prepared.revokeLocalSubjectId === disabled.subjectId)
        return route.fulfill({ status: 409, json: { error: "confirmed_rights_publication_unconfirmed", serverApplication: "pending" } });
      return route.fulfill({ json: { policySha256, historyPath: "fixture", serverApplication: "pending" } });
    }
    return route.fulfill({ status: 404, json: {} });
  });
  await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/local-revocation-test`);
  await page.getByRole("row", { name: /alice/ }).getByRole("button", { name: "Supprimer", exact: true }).click();
  await page.getByText("Compte supprimé. Le moteur confirme le retrait des droits de ce compte.").waitFor();
  assert.equal(await page.getByRole("row", { name: /alice/ }).count(), 0);
  await page.getByRole("row", { name: /bob/ }).getByRole("button", { name: "Désactiver", exact: true }).click();
  await page.getByText("Compte désactivé. Le moteur confirme le retrait des droits de ce compte.").waitFor();
  assert.match(await page.getByRole("row", { name: /bob/ }).innerText(), /Désactivé/);
  assert.equal(await page.getByText("En attente", { exact: true }).count(), 1, "unrelated desired rights remain pending");
  assert.deepEqual(posted, [deleted, disabled].map((item, index) => ({ organizationId: "org", hubId: "hub",
    accountRevision: String(index + 2), revokeLocalSubjectId: item.subjectId })));
  assert.deepEqual(approvals, Array.from({ length: 2 }, () => ({ confirmationSha256, applyToEngine: true })));
  assert.equal(prompts.length, 2);
  assert.ok(prompts.every(prompt => prompt.includes("interrompre les sessions actives")));
});
