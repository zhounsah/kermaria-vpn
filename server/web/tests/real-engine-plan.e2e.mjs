// LAB_ONLY opt-in: real Vite, API, Rust engine and local QUIC session; no routing/interception.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer as tcpServer } from "node:net";
import { readFile } from "node:fs/promises";
import { readSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { createInterface } from "node:readline";
import { createServer } from "vite";

const required = name => { const value = process.env[name]; if (!value) throw new Error(`LAB_ONLY: ${name} absent`); return value; };
if (process.env.KVP_REAL_BROWSER_E2E !== "LAB_ONLY") throw new Error("LAB_ONLY opt-in requis");
const playwright = required("KVP_PLAYWRIGHT_MODULE");
const admin = required("KVP_E2E_ADMIN_TOKEN"), auditor = required("KVP_E2E_AUDITOR_TOKEN");
const enginePort = required("KVP_REAL_ENGINE_PORT"), readToken = required("KVP_REAL_ENGINE_TOKEN"), controlToken = required("KVP_REAL_CONTROL_TOKEN");
const auditPath = required("KVP_E2E_AUDIT_PATH"), apiDll = required("KVP_E2E_API_DLL");
// Parent assigns this process to a private Windows Job before any child starts.
const gate = Buffer.alloc(1);
if (readSync(0, gate, 0, 1, null) !== 1 || gate[0] !== 0x47) throw new Error("job isolé requis");
const { chromium } = await import(pathToFileURL(playwright).href);
const deadline = async (promise, ms, label) => {
  let timer; try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(label)), ms); })]); }
  finally { clearTimeout(timer); }
};
const reservePort = async () => {
  const socket = tcpServer(); await new Promise((resolve, reject) => { socket.once("error", reject); socket.listen(0, "127.0.0.1", resolve); });
  const port = socket.address().port; await new Promise((resolve, reject) => socket.close(e => e ? reject(e) : resolve())); return port;
};
const webPort = await reservePort(), webOrigin = `http://127.0.0.1:${webPort}`;
const apiEnv = { ...process.env, KVPN_LAB_ADMIN_TOKEN:admin, KVPN_LAB_AUDITOR_TOKEN:auditor, KVPN_LAB_ORGANIZATION:"org-a",
  KVPN_LAB_AUDIT_PATH:auditPath, KVPN_LAB_PORT:"0", KVPN_LAB_ENGINE_PORT:enginePort, KVPN_LAB_ENGINE_TOKEN:readToken,
  KVPN_LAB_CONTROL_TOKEN:controlToken, KVPN_LAB_WEB_ORIGIN:webOrigin, Logging__LogLevel__Default:"Warning", "Logging__LogLevel__Microsoft.Hosting.Lifetime":"Information" };
let api, vite, browser;
let capturedKey;
const responseCorrelations = [];
try {
  api = spawn("dotnet", [apiDll], {env:apiEnv, stdio:["ignore","pipe","pipe"], windowsHide:true});
  api.stderr.resume();
  const apiAddress = await deadline(new Promise((resolve, reject) => {
    const lines = createInterface({input:api.stdout});
    lines.on("line", line => { const match = line.match(/Now listening on: (http:\/\/127\.0\.0\.1:\d+)/); if (match) resolve(match[1]); });
    api.once("error", reject); api.once("exit", () => reject(new Error("API terminée avant écoute")));
  }), 20000, "démarrage API expiré");
  vite = await createServer({ configFile:false, root:process.cwd(), logLevel:"silent", plugins:[(await import("@vitejs/plugin-react")).default()],
    server:{host:"127.0.0.1", port:webPort, strictPort:true, proxy:{"/api":apiAddress}} });
  await vite.listen();
  browser = await chromium.launch({headless:true, ...(process.env.KVP_BROWSER_EXE ? {executablePath:process.env.KVP_BROWSER_EXE} : {})});
  const context = await browser.newContext({viewport:{width:1440,height:900}});
  const page = await context.newPage(); page.setDefaultTimeout(10000);
  const pageErrors = [], consoleErrors = [], requests = [];
  page.on("console", msg => {
    if (msg.type() !== "error" || /\b(?:401|403|409|503)\b/.test(msg.text())) return;
    consoleErrors.push("erreur console inattendue");
  });
  page.on("pageerror", () => pageErrors.push("pageerror"));
  page.on("request", req => {
    if (req.method() === "POST" && new URL(req.url()).pathname === "/api/v1/engine/providers/plan") {
      requests.push({ body:req.postDataJSON(), headers:req.allHeaders() });
    }
  });
  await page.goto(webOrigin, {waitUntil:"networkidle"});
  assert.equal(new URL(page.url()).origin, webOrigin);
  assert.match(await page.title(), /Kermaria/i);
  assert.equal(await page.locator("vite-error-overlay").count(), 0);
  await page.getByLabel("Jeton d’accès").fill(admin);
  await page.getByRole("button", {name:"Ouvrir la session"}).click();
  await page.getByRole("button", {name:"Diagnostics", exact:true}).click();
  const panel = page.locator("section").filter({has:page.getByRole("heading",{name:"Planification consultative"})});
  const providerPanel = page.locator("section").filter({has:page.getByRole("heading",{name:"Protocoles du moteur"})});
  const runtimePanel = page.getByRole("region", {name:"Supervision du cycle provider",exact:true});
  await runtimePanel.getByText("Aucune tentative de cycle observée dans cette capture.", {exact:true}).waitFor();
  await runtimePanel.getByRole("button", {name:"Relire le cycle"}).click();
  await runtimePanel.getByText("Aucune tentative de cycle observée dans cette capture.", {exact:true}).waitFor();
  assert.doesNotMatch(await runtimePanel.innerText(), /connecté|connected/i);
  await providerPanel.getByText("Disponibilité non vérifiée").first().waitFor();
  assert.doesNotMatch(await providerPanel.innerText(), /connecté|connected/i);
  const selector = panel.getByLabel("Session authentifiée");
  await selector.locator("option").nth(1).waitFor({state:"attached"});
  await selector.selectOption({index:1});
  const selected = await selector.inputValue();
  assert.match(selected, /^hub-a\/1\/[0-9a-f]{32}$/);
  await panel.getByText("10.2.0.0/24",{exact:false}).first().waitFor();
  assert.equal(await panel.getByRole("button",{name:"Demander une planification"}).isDisabled(), true);
  await panel.getByLabel(/10\.2\.0\.0\/24/).check();
  await panel.getByLabel(/internal\.example/).check();
  const providerInput = panel.getByLabel("Identifiant du provider");
  for (const [value, expected] of [["aZ09_-", true], ["a.b", false], ["a b", false], ["é", false], ["a/b", false]]) {
    await providerInput.fill(value);
    assert.equal(await providerInput.evaluate(input => input.checkValidity()), expected, `validité HTML ${value}`);
  }
  await panel.getByLabel("Identifiant du provider").fill("quic-lab");
  await panel.getByLabel("Protocole").selectOption("quic");
  assert.equal(await panel.locator('option[value="wireguard"]').evaluate(o => o.disabled), true);
  await panel.getByLabel("Motif").fill("test e2e local");
  for (let i=0; i<2; i++) {
    const response = page.waitForResponse(res => res.request().method() === "POST" && new URL(res.url()).pathname === "/api/v1/engine/providers/plan");
    await panel.getByRole("button",{name:"Demander une planification"}).click();
    const result = await response;
    assert.equal(result.status(), 503);
    const correlation = await result.headerValue("x-correlation-id");
    assert.match(correlation, /^[0-9a-f]{32}$/);
    responseCorrelations.push(correlation);
    await panel.getByText(/Planification indisponible \(503\)/).waitFor();
  }
  assert.doesNotMatch(await providerPanel.innerText(), /connecté|connected/i);
  assert.equal(requests.length, 2);
  for (const item of requests) {
    assert.deepEqual(item.body, {providerId:"quic-lab",protocol:"quic",layer:"L3",routes:["10.2.0.0/24"],dnsSuffixes:["internal.example"],target:{hubId:"hub-a",portId:1,generation:selected.split("/")[2]}});
    const headers = await item.headers;
    item.key = headers["idempotency-key"];
    assert.ok(headers["x-kvpn-csrf"] && item.key, "CSRF et idempotence transmis");
    assert.equal(headers.origin, webOrigin);
  }
  assert.ok(requests[0].key === requests[1].key, "clé de reprise cohérente"); capturedKey = requests[0].key;
  assert.equal(new Set(responseCorrelations).size, 2, "ID serveur distinct par tentative, même clé de reprise");
  // Negative requests go to the real API. No requests are routed or fulfilled by Playwright.
  const csrfMissing = await page.evaluate(async () => (await fetch("/api/v1/engine/providers/plan", {method:"POST",headers:{"Content-Type":"application/json","Idempotency-Key":crypto.randomUUID(),"X-Action-Reason":"test local"},body:"{}"})).status);
  assert.equal(csrfMissing, 403);
  const session = await page.evaluate(async () => (await (await fetch("/api/v1/admin-session")).json()));
  assert.ok(session.csrf);
  const cookies = await context.cookies(); const cookie = cookies.find(c => c.name === "kvpn_admin_session"); assert.ok(cookie);
  const rawHeaders = {"Cookie":`${cookie.name}=${cookie.value}`,"Content-Type":"application/json","X-KVPN-CSRF":session.csrf,"Idempotency-Key":capturedKey,"X-Action-Reason":"test e2e local"};
  const evilOrigin = await fetch(`${apiAddress}/api/v1/engine/providers/plan`, {method:"POST",headers:{...rawHeaders,Origin:"http://attacker.invalid"},body:JSON.stringify(requests[0].body)});
  assert.equal(evilOrigin.status,403);
  const replay = await fetch(`${apiAddress}/api/v1/engine/providers/plan`, {method:"POST",headers:{...rawHeaders,Origin:webOrigin},body:JSON.stringify({...requests[0].body,providerId:"different"})});
  assert.equal(replay.status,409);
  const auditorContext = await browser.newContext({viewport:{width:1440,height:900}});
  const auditorPage = await auditorContext.newPage(); auditorPage.setDefaultTimeout(10000);
  await auditorPage.goto(webOrigin, {waitUntil:"networkidle"});
  await auditorPage.getByLabel("Jeton d’accès").fill(auditor);
  await auditorPage.getByRole("button",{name:"Ouvrir la session"}).click();
  await auditorPage.getByRole("button",{name:"Diagnostics",exact:true}).click();
  await auditorPage.getByText("Lecture non autorisée pour ce rôle.", {exact:true}).waitFor();
  assert.equal(await auditorPage.evaluate(async () => (await fetch("/api/v1/engine/provider-runtime")).status),403);
  assert.equal(await auditorPage.getByRole("heading",{name:"Planification consultative"}).count(),0);
  const denied = await auditorPage.evaluate(async payload => {
    const session = await (await fetch("/api/v1/admin-session")).json();
    return (await fetch("/api/v1/engine/providers/plan", {method:"POST",headers:{"Content-Type":"application/json","X-KVPN-CSRF":session.csrf,"Idempotency-Key":crypto.randomUUID(),"X-Action-Reason":"test local"},body:JSON.stringify(payload)})).status;
  },requests[0].body);
  assert.equal(denied,403);
  if (process.env.KVP_E2E_SCREENSHOT) await page.screenshot({path:process.env.KVP_E2E_SCREENSHOT, fullPage:true});
  assert.deepEqual(pageErrors, []);
  assert.deepEqual(consoleErrors, []);
  await auditorContext.close(); await context.close();
} finally {
  const failures = [];
  if (browser) try { await deadline(browser.close(),10000,"arrêt navigateur non confirmé"); } catch { failures.push("navigateur"); }
  if (vite) try { await deadline(vite.close(),10000,"arrêt Vite non confirmé"); } catch { failures.push("Vite"); }
  if (api) {
    try {
      if (api.exitCode === null && api.signalCode === null) { const exited = new Promise(resolve => api.once("exit",resolve)); api.kill(); await deadline(exited,10000,"arrêt API non confirmé"); }
    } catch { failures.push("API"); }
  }
  if (failures.length) throw new Error(`Nettoyage non confirmé : ${failures.join(", ")}`);
}
const audit = (await readFile(auditPath,"utf8")).trim().split("\n").map(line=>JSON.parse(line));
const entries = audit.filter(e=>e.Action === "engine.provider.plan");
assert.equal(entries.filter(e=>e.Result === "intent" && e.Key === capturedKey).length,1);
assert.equal(entries.filter(e=>e.Result === "retry").length,1);
assert.equal(entries.filter(e=>e.Result === "engine_refused_unavailable").length,2);
assert.ok(entries.some(e=>e.Result === "replay_conflict") && entries.some(e=>e.Result === "forbidden"));
assert.ok(audit.some(e=>e.Action === "admin.session.csrf" && e.Result === "forbidden"));
const outcomes = entries.filter(e=>e.Result === "engine_refused_unavailable");
assert.deepEqual(outcomes.map(e=>e.CorrelationId).sort(), [...responseCorrelations].sort(), "réponses HTTP et résultats audit corrélés exactement");
const attempts = entries.filter(e=>e.Result === "intent" || e.Result === "retry");
assert.deepEqual(attempts.map(e=>e.CorrelationId).sort(), [...responseCorrelations].sort(), "intentions/reprises et réponses HTTP corrélées exactement");
const text = JSON.stringify(audit);
const runtimeAudit = audit.filter(e=>e.Action === "engine.provider.runtime.read");
assert.ok(runtimeAudit.filter(e=>e.Result === "observed").length >= 2 && runtimeAudit.some(e=>e.Result === "forbidden"));
assert.ok(!text.includes(admin) && !text.includes(auditor) && !text.includes(readToken) && !text.includes(controlToken));
console.log("LAB_ONLY Playwright sans interception : cible, routes/DNS, deux 503, RBAC/CSRF/origine/rejeu et audit vérifiés");
console.log("LAB_ONLY supervision Web → API .NET → Rust sans interception : capture vide réelle, relecture et refus auditeur 403 audités ; HOLD/Quarantine non exécutés dans ce banc");
console.log("LAB_ONLY nettoyage confirmé : navigateur, Vite et processus API terminés");
