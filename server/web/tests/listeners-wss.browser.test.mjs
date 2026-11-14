// UI fixture only: real React/Edge, mocked API. No VPN or native engine proof.
import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { createServer } from "vite";

test("listeners WSS data remains explicit and raw TLS remains the default", { skip: !process.env.KVP_PLAYWRIGHT_MODULE, timeout: 45000 }, async t => {
  const { chromium } = await import(pathToFileURL(process.env.KVP_PLAYWRIGHT_MODULE).href);
  const vite = await createServer({ server: { host: "127.0.0.1", port: 0 }, logLevel: "silent" });
  await vite.listen();
  let browser;
  t.after(async () => { try { await browser?.close(); } finally { await vite.close(); } });
  browser = await chromium.launch({ headless: true, executablePath: process.env.KVP_BROWSER_EXE });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  const errors = []; page.on("pageerror", error => errors.push(error.message));
  const configuration = { schema_version: 1, revision: 7, listeners: [{ id: "tls", enabled: true, type: "tls_tcp", bind: "127.0.0.1", port: 443, certificate_ref: "configured" }] };
  let writes = 0;
  await page.route("**/api/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (route.request().method() !== "GET") writes++;
    let body, status = 200;
    if (path === "/api/v1/admin-session") body = { organization: "org-lab", role: "admin", mode: "LAB_ONLY", csrf: "a".repeat(43), expiresAt: "2099-01-01T00:00:00Z" };
    else if (path === "/api/v1/health") body = { mode: "LAB_ONLY", engineState: "unavailable" };
    else if (path === "/api/v1/hubs") body = { organization: "org-lab", hubs: [] };
    else if (path === "/api/v1/audit") body = { entries: [] };
    else if (path === "/api/v1/capabilities") body = { mode: "LAB_ONLY", organization: "org-lab", role: "admin", permissions: ["engine.listeners.read", "engine.listeners.write"], engineReadConfigured: true, engineControlConfigured: true };
    else if (path === "/api/v1/engine/listeners") body = { version: 1, mode: "LAB_ONLY", organization_id: "org-lab", revision: 7, configuration, listeners: [], audit_error: null };
    else { status = 503; body = {}; }
    await route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
  });
  await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/`);
  assert.match(await page.title(), /Kermaria/);
  await page.getByRole("button", { name: "Listeners VPN", exact: true }).click();
  const panel = page.getByRole("region", { name: "Proposition de remplacement intégral", exact: true });
  await panel.getByText("Révision moteur attendue 7", { exact: true }).waitFor();
  await panel.getByRole("button", { name: "Ajouter un listener", exact: true }).click();
  const type = panel.locator("select").filter({ has: page.locator('option[value="wss_data"]') }).last();
  assert.equal(await type.inputValue(), "tls_tcp");
  await type.selectOption("wss_data");
  assert.equal(await type.inputValue(), "wss_data");
  assert.equal(await panel.getByRole("checkbox", { name: "Activé dans la configuration", exact: true }).last().isChecked(), false);
  assert.equal(writes, 0);
  assert.equal(await page.locator("vite-error-overlay").count(), 0);
  assert.deepEqual(errors, []);
  if (process.env.KVP_WSS_UI_EVIDENCE) {
    const out = resolve(process.env.KVP_WSS_UI_EVIDENCE); await mkdir(out, { recursive: true });
    await page.screenshot({ path: resolve(out, "ui-fixture-desktop.png") });
    await writeFile(resolve(out, "ui-fixture.json"), JSON.stringify({ source: "mocked_api_rendered_ui_fixture_only", browserPlugin: "unavailable", title: await page.title(), selectedType: "wss_data", defaultType: "tls_tcp", newListenerEnabled: false, writes, errors, vpnNativeQualified: false }, null, 2));
  }
});
