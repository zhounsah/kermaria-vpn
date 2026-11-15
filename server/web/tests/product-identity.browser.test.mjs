// Rendered UI fixtures only. No native engine, installed product or VPN proof.
import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { createServer } from "vite";

for (const mode of ["PREPRODUCTION_CANDIDATE", "LAB_ONLY"]) {
  test(`neutral product identity keeps ${mode} diagnostics separate`, { timeout: 45000 }, async t => {
    assert.ok(process.env.KVP_PLAYWRIGHT_MODULE, "explicit existing Playwright module required");
    const { chromium } = await import(pathToFileURL(process.env.KVP_PLAYWRIGHT_MODULE).href);
    const vite = await createServer({ server: { host: "127.0.0.1", port: 0 }, logLevel: "silent" });
    await vite.listen();
    let browser;
    t.after(async () => { try { await browser?.close(); } finally { await vite.close(); } });
    browser = await chromium.launch({ headless: true, executablePath: process.env.KVP_BROWSER_EXE });
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = []; page.on("pageerror", e => errors.push(e.message));
    page.on("console", message => { if (["error", "warning"].includes(message.type())) errors.push(message.text()); });
    await page.route("**/deployment.json", route => route.fulfill({ contentType: "application/json", body: JSON.stringify({ schema: 1, mode, windowsAuthentication: false }) }));
    await page.route("**/api/v1/**", route => route.fulfill({ contentType: "application/json", body: JSON.stringify({ error: "unauthorized" }) }));
    await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/`);
    await page.locator('.mode-label').filter({ hasText: mode === "LAB_ONLY" ? "Laboratoire" : "Kermaria VPN" }).waitFor();
    assert.equal(await page.title(), "Kermaria VPN");
    assert.equal((await page.locator('.topbar').innerText()).trim(), "Kermaria VPN");
    assert.equal((await page.locator('.sidebar-foot').innerText()).trim(), "Kermaria VPN");
    assert.equal(await page.getByRole('heading', { name: "Console d’administration", exact: true }).count(), 1);
    await page.getByRole('combobox').first().selectOption('en');
    await page.getByRole('heading', { name: 'Administration console', exact: true }).waitFor();
    assert.equal((await page.locator('.topbar').innerText()).trim(), "Kermaria VPN");
    if (mode === "LAB_ONLY") assert.equal((await page.locator('.mode-label').innerText()).trim(), "Laboratory");
    assert.equal(await page.locator('vite-error-overlay').count(), 0);
    assert.deepEqual(errors, []);
    if (mode === "LAB_ONLY") {
      // The historical demonstration is a different component, enabled only by
      // the exact explicit flag. Its warning must survive the product rename.
      let requests = 0;
      await page.route('**/api/v1/**', route => { requests++; return route.abort(); });
      await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/?ui_mock=LAB_ONLY`);
      await page.getByText('Données fictives', { exact: true }).waitFor();
      assert.equal(await page.getByText('DÉMONSTRATION LAB_ONLY', { exact: true }).count(), 1);
      assert.equal(requests, 0, 'explicit demonstration must never call the API');
      await page.getByRole('button', { name: 'Journal', exact: true }).click();
      await page.getByRole('heading', { name: 'Journal fictif', exact: true }).waitFor();
      assert.deepEqual(errors, []);
    }
    if (process.env.KVP_IDENTITY_UI_EVIDENCE) {
      const out = resolve(process.env.KVP_IDENTITY_UI_EVIDENCE); await mkdir(out, { recursive: true });
      await page.screenshot({ path: resolve(out, `${mode}.png`) });
      await writeFile(resolve(out, `${mode}.json`), JSON.stringify({ source: 'rendered_ui_fixture_only', browserPath: 'Playwright; Browser plugin not available', mode, title: await page.title(), productBrand: 'Kermaria VPN', separateMockWarning: mode === 'LAB_ONLY', languageInteraction: 'fr_to_en', viewport: { width: 1440, height: 1000 }, errors, nativeVpnQualified: false }, null, 2));
    }
  });
}
