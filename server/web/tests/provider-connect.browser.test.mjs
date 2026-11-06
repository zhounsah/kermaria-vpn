// Opt-in : KVP_PLAYWRIGHT_MODULE pointe vers playwright/index.mjs installé localement.
import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { createServer } from "vite";

test("interface de connexion : inventaire, droits, refus 503 et reprise", { skip: !process.env.KVP_PLAYWRIGHT_MODULE, timeout: 30000 }, async t => {
  const { chromium } = await import(pathToFileURL(process.env.KVP_PLAYWRIGHT_MODULE).href);
  const server = await createServer({ server: { host: "127.0.0.1", port: 0 }, logLevel: "silent" });
  await server.listen();
  let browser; t.after(async () => { try { await browser?.close(); } finally { await server.close(); } });
  browser = await chromium.launch({ headless: true, ...(process.env.KVP_BROWSER_EXE ? {executablePath:process.env.KVP_BROWSER_EXE} : {}) });
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  const calls = [];
  let inventoryMode = "valid"; let allowed = true;
  const inventory = {version:1,mode:"LAB_ONLY",organization:"org-lab",source:"engine",fallback:false,quicObservedSessions:0,providers:[{id:"quic",state:"unavailable",l2:true,l3:true}, ...["ikev2","openvpn","sstp","wireguard"].map(id => ({id,state:"unsupported",l2:false,l3:false}))]};
  await page.route("**/api/v1/**", async route => {
    const url = new URL(route.request().url());
    let body; let status = 200;
    switch (url.pathname) {
      case "/api/v1/admin-session": body = {mode:"LAB_ONLY",csrf:"a".repeat(43),expiresAt:"2099-01-01T00:00:00Z"}; break;
      case "/api/v1/health": body = {mode:"LAB_ONLY",engineState:"available"}; break;
      case "/api/v1/hubs": body = {organization:"org-lab",hubs:[]}; break;
      case "/api/v1/audit": body = {entries:[]}; break;
      case "/api/v1/capabilities": body = {mode:"LAB_ONLY",organization:"org-lab",role:"admin",permissions:allowed ? ["engine.provider.connect"] : [],engineReadConfigured:true,engineControlConfigured:false}; break;
      case "/api/v1/engine/status": body = {version:2,mode:"LAB_ONLY",organization:"org-lab",engineState:"available",hubs:[],sessions:[]}; break;
      case "/api/v1/engine/providers": if (inventoryMode === "missing") { status = 503; body = {}; } else body = {...inventory, fallback:inventoryMode === "invalid"}; break;
      case "/api/v1/engine/providers/connect": calls.push({headers:route.request().headers(),body:route.request().postDataJSON()}); status = 503; body = {mode:"LAB_ONLY",organization:"org-lab",result:"unavailable",reason:"provider_activation_unavailable",fallback:false}; break;
      default: status = 404; body = {};
    }
    await route.fulfill({status,contentType:"application/json",body:JSON.stringify(body)});
  });
  await page.goto(`http://127.0.0.1:${server.httpServer.address().port}/`);
  await page.getByRole("button",{name:"Diagnostics",exact:true}).click();
  const panel = page.locator("section").filter({hasText:"Connexion fournisseur"});
  await panel.getByLabel("Protocole").waitFor();
  for (const id of ["openvpn","ikev2","sstp","wireguard"]) assert.equal(await panel.locator(`option[value="${id}"]`).evaluate(option => option.disabled),true);
  const providerInput = panel.getByLabel("Identifiant du fournisseur");
  for (const [value, expected] of [["aZ09_-", true], ["a.b", false], ["a b", false], ["é", false], ["a/b", false]]) {
    await providerInput.fill(value);
    assert.equal(await providerInput.evaluate(input => input.checkValidity()), expected, `validité HTML ${value}`);
  }
  await panel.getByLabel("Identifiant du fournisseur").fill("gw-a");
  await panel.getByLabel("Protocole").selectOption("quic");
  await panel.getByLabel("Couche").selectOption("L3");
  await panel.getByLabel("Motif").fill("essai lab");
  await panel.getByRole("button",{name:"Demander la connexion"}).click();
  await panel.getByText("Connexion indisponible : aucune activation n’a été confirmée.").waitFor();
  await Promise.all([page.waitForResponse(response => response.url().endsWith("/providers/connect")), panel.getByRole("button",{name:"Demander la connexion"}).click()]);
  await panel.getByText("Connexion indisponible : aucune activation n’a été confirmée.").waitFor();
  assert.equal(calls.length,2);
  assert.equal(calls[0].headers["idempotency-key"],calls[1].headers["idempotency-key"]);
  assert.deepEqual(calls[0].body,{providerId:"gw-a",protocol:"quic",layer:"L3",routes:[],dnsSuffixes:[]});
  inventoryMode = "missing";
  await page.getByRole("button",{name:/Actualiser/}).click();
  await panel.getByText(/inventaire ou autorisation manquante/).waitFor();
  assert.equal(await panel.getByRole("button",{name:"Demander la connexion"}).isDisabled(),true);
  inventoryMode = "valid";
  await page.getByRole("button",{name:/Actualiser/}).click();
  await panel.locator('option[value="quic"]').waitFor({state:"attached"});
  allowed = false;
  await page.getByRole("button",{name:/Actualiser/}).click();
  await panel.getByText(/inventaire ou autorisation manquante/).waitFor();
  assert.equal(await panel.getByRole("button",{name:"Demander la connexion"}).isDisabled(),true);
  allowed = true; inventoryMode = "invalid";
  await page.getByRole("button",{name:/Actualiser/}).click();
  await page.getByRole("alert").waitFor();
  assert.equal(await panel.getByRole("button",{name:"Demander la connexion"}).count(),0);
  assert.equal(calls.length,2);
});
