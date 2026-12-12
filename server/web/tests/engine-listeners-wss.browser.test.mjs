import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { createServer } from "vite";

const playwright = process.env.KVP_PLAYWRIGHT_MODULE;
test("commercial listener panel requires explicit WSS and verifies its transport", { skip: !playwright, timeout: 30000 }, async t => {
  const { chromium } = await import(pathToFileURL(playwright).href);
  const vite = await createServer({ logLevel: "silent", server: { host: "127.0.0.1", port: 0 }, plugins: [{
    name: "test-commercial-listeners",
    resolveId(id) { if (id === "virtual:commercial-listeners") return "\0commercial-listeners"; },
    load(id) {
      if (id === "\0commercial-listeners") return `import React from "react"; import { createRoot } from "react-dom/client";
        import { LanguageProvider } from "/src/i18n.tsx"; import Panel from "/src/EngineListenersPanel.tsx";
        import HubProfileExport from "/src/HubProfileExport.tsx";
        const view = location.search === "?export"
          ? React.createElement(HubProfileExport, { organizationId:"fixture", hubId:"hub", token:"", disabled:false,
              target:{id:"user", name:"LAB_ONLY", modes:["l2"], usesClientCertificate:false}, onClose:()=>{} })
          : React.createElement(Panel,
              {organizations:[{id:"fixture",name:"LAB_ONLY"}], token:"", disabled:false, onEditingChange:()=>{}});
        createRoot(document.getElementById("root")).render(React.createElement(LanguageProvider, null, view));`;
    },
    configureServer(server) {
      server.middlewares.use("/commercial-listeners-test", async (_req, res) => {
        const html = await server.transformIndexHtml("/commercial-listeners-test",
          '<html><head><title>Commercial listener fixture</title></head><body><div id="root"></div><script type="module" src="/@id/virtual:commercial-listeners"></script></body></html>');
        res.setHeader("Content-Type", "text/html");
        res.end(html);
      });
    }
  }] });
  await vite.listen();
  t.after(() => vite.close());
  const browser = await chromium.launch({ headless: true, executablePath: process.env.KVP_BROWSER_EXE });
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", message => { if (message.type() === "error") errors.push(message.text()); });
  const primary = { address: "192.0.2.10", port: 443, bound: true };
  let supportsWss = false;
  const requests = [];
  let exports = 0;
  await page.route("**/api/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/automatic-renewal")) return route.fulfill({ json: { state: "disabled" } });
    if (path === "/api/v1/hubs/fixture/hub/users/user/profile") {
      const body = route.request().postDataJSON();
      assert.equal(body.wssListenerPort, 8443);
      assert.equal(body.externalPort, 7443);
      exports++;
      const profile = { Organization: "fixture", Hub: "hub", TransportRemoteIp: primary.address,
        ServerName: "vpn.example.test", AdapterName: "Kermaria VPN", EthernetDhcp: true, TransportRemotePort: 7443,
        WssEndpoint: exports === 1 ? undefined : "wss://vpn.example.test:7443/kermaria/data/v1" };
      return route.fulfill({ json: { Mode: "ACTIVE_CANDIDATE", Profiles: [profile] } });
    }
    assert.equal(path, "/api/v1/engine-setup/provision/listeners");
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON();
      requests.push(body);
      return route.fulfill({ json: { ok: true, status: "applied", port: body.port, type: requests.length === 1 ? "tls_tcp" : "wss_data" } });
    }
    const listeners = [primary];
    if (requests.length >= 2) listeners.push({ ...primary, type: "wss_data", port: 8443 });
    return route.fulfill({ json: { state: "observed", revision: "7", organizationId: "fixture", primaryAddress: primary.address,
      canAdd: true, canStart: false, requiresRestart: false, listeners, ...(supportsWss ? { supportsWss } : {}) } });
  });
  const url = `http://127.0.0.1:${vite.httpServer.address().port}/commercial-listeners-test`;
  await page.goto(url);
  const add = page.getByRole("button", { name: "Ajouter un port d’écoute" });
  await add.click();
  const protocol = page.getByRole("combobox", { name: "Transport" });
  assert.equal(await protocol.count(), 0);
  await page.getByRole("button", { name: "Annuler" }).click();
  supportsWss = true;
  await page.reload();
  for (let attempt = 1; attempt <= 2; attempt++) {
    await add.click();
    assert.equal(await protocol.inputValue(), "tls_tcp");
    await protocol.selectOption("wss_data");
    await page.getByRole("spinbutton").fill("8443");
    await page.getByRole("button", { name: "Appliquer" }).click();
    if (attempt === 1) await page.getByRole("alert").waitFor();
    else await page.getByText("WSS", { exact: true }).waitFor();
    assert.deepEqual(requests[attempt - 1], { organizationId: "fixture", expectedRevision: "7", address: primary.address,
      port: 8443, type: "wss_data", acceptSessionInterruption: false });
  }
  assert.equal(page.url(), url);
  assert.equal(await page.title(), "Commercial listener fixture");
  assert.equal(await page.locator("vite-error-overlay").count(), 0);
  assert.equal(await page.getByRole("row").count(), 3);
  await page.goto(url + "?export");
  await protocol.selectOption("wss_data");
  await page.getByLabel("Port d’écoute WSS du moteur").fill("8443");
  await page.getByLabel("Adresse IPv4 du serveur utilisée par le client").fill(primary.address);
  await page.getByLabel("Nom DNS du certificat serveur").fill("vpn.example.test");
  await page.getByText("Options avancées de connexion").click();
  await page.getByLabel("Port TCP externe si différent du port d’écoute").fill("7443");
  const download = page.getByRole("button", { name: "Télécharger le profil VPN" });
  await download.click();
  await page.getByRole("alert").waitFor();
  const received = page.waitForEvent("download");
  await download.click();
  assert.equal((await received).suggestedFilename(), "kermaria-profile.json");
  assert.equal(exports, 2);
  assert.deepEqual(errors, []);
});
