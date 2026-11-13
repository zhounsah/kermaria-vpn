// Browser plugin not available. Real Chromium/Edge, real Control API and machine.
// A local relay may transport HTTP over the existing private PowerShell Direct link.
// No route interception, fixture, fake engine or injected session response.
import assert from "node:assert/strict";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const { chromium } = await import(pathToFileURL(process.env.KVP_PLAYWRIGHT_MODULE).href);
const phase = process.argv[2] ?? "state";
assert(["state", "disconnect", "configure", "always-on", "apply", "export"].includes(phase));
const evidence = resolve(process.env.KVP_EVIDENCE_DIRECTORY);
await mkdir(evidence, { recursive: true });
const browser = await chromium.launch({ headless: true, executablePath: process.env.KVP_BROWSER_EXE });
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
page.setDefaultTimeout(20000);
const errors = [];
page.on("pageerror", error => errors.push(error.message));
page.on("console", message => { if (message.type() === "error" && !/\b(?:401|403|503)\b/.test(message.text())) errors.push(message.text()); });
const actions = [];
try {
  await page.goto(process.env.KVP_WEB_URL ?? "http://127.0.0.1:5088/");
  assert.equal(await page.title(), "Kermaria VPN — Administration");
  await page.getByLabel("Jeton d’accès").fill((await readFile(process.env.KVP_ADMIN_TOKEN_FILE, "utf8")).trim());
  await page.getByRole("button", { name: "Ouvrir la session", exact: true }).click();
  await page.getByText("Organisation : org-lab", { exact: false }).waitFor({ timeout: 60000 });
  assert.equal(await page.getByText("Hubs simulés", { exact: true }).count(), 0);
  await page.getByRole("button", { name: "Clients", exact: true }).click();
  const managed = page.getByRole("region", { name: "Postes et adaptateurs administrés", exact: true });
  await managed.locator("select").first().selectOption("KVP-SPEED8-CLI");
  await managed.getByText(/Révision demandée \d+/).waitFor();
  if (phase === "export") {
    const downloading = page.waitForEvent("download");
    await managed.getByRole("button", { name: "Télécharger le fichier d’enrôlement", exact: true }).click();
    const download = await downloading;
    await download.saveAs(resolve(evidence, "enrollment.json"));
    const bundle = JSON.parse(await readFile(resolve(evidence, "enrollment.json"), "utf8"));
    assert.equal(bundle.scope.machineId, "KVP-SPEED8-CLI");
    assert.equal(bundle.schema, "kermaria-managed-enrollment-v1");
    actions.push("Export Web réel du fichier public de rattachement");
    await managed.getByText(/Révision demandée \d+/).waitFor();
  }
  if (phase === "disconnect") {
    const button = managed.getByRole("button", { name: "Déconnecter", exact: true }).last();
    await until(async () => await button.isEnabled(), 75);
    await button.click();
    actions.push("Bouton Web Déconnecter");
    await until(async () => !(await detail()).snapshot.lastObservation?.sessions?.length, 90);
  }
  if (phase === "apply") {
    await managed.getByRole("button", { name: "Mettre l’application en attente", exact: true }).click();
    await page.waitForTimeout(2000);
    console.log(await managed.innerText());
    await until(async () => { const value = await detail(); return value.snapshot.applied?.revision === value.snapshot.desired?.revision && value.snapshot.lastObservation?.appliedRevision === value.snapshot.desired?.revision && value.snapshot.lastObservation?.status === "applied"; }, 60);
    actions.push("Application réelle de la révision déjà publiée");
  }
  if (phase === "configure" || phase === "always-on") {
    const initial = await detail();
    await managed.getByText("Configuration du poste", { exact: true }).click();
    await managed.getByRole("button", { name: "Charger le brouillon", exact: true }).click();
    if (phase === "configure")
      await managed.getByLabel("Nom", { exact: true }).nth(1).fill("Speed8 Web vers WPF 0.8 LAB_ONLY");
    else {
      const advanced = managed.getByText("Document avancé", { exact: true });
      await advanced.click();
      const input = managed.getByLabel("Document JSON", { exact: true });
      const document = JSON.parse(await input.inputValue());
      assert.equal(document.profiles.length, 1);
      document.always_on_profile_id = document.profiles[0].id;
      await input.fill(JSON.stringify(document, null, 2));
    }
    await managed.getByRole("button", { name: "Publier la configuration", exact: true }).click();
    await until(async () => (await detail()).snapshot.desired?.revision === initial.snapshot.desired.revision + 1, 45);
    await managed.getByText(new RegExp("Révision demandée " + (initial.snapshot.desired.revision + 1) + " ·")).waitFor();
    const apply = managed.getByRole("button", { name: "Mettre l’application en attente", exact: true });
    await until(async () => await apply.isEnabled(), 30);
    console.log("native apply click ready");
    await apply.click();
    console.log("native apply clicked");
    await until(async () => {
      const value = await detail();
      return value.snapshot.applied?.revision === value.snapshot.desired?.revision &&
        value.snapshot.lastObservation?.appliedRevision === value.snapshot.desired?.revision;
    }, 90);
    actions.push("Publication et application réelles de la révision " + (initial.snapshot.desired.revision + 1));
  }
  const observation = await detail();
  await managed.screenshot({ path: resolve(evidence, "web-" + phase + ".png") });
  await page.screenshot({ path: resolve(evidence, "web-" + phase + "-viewport.png") });
  const body = await page.locator("body").innerText();
  assert(!/vite-error-overlay|Internal Server Error/.test(body));
  assert.equal(errors.length, 0, errors.join("\n"));
  await writeFile(resolve(evidence, "web-" + phase + ".json"), JSON.stringify({
    source: "native_browser_control_api", mode: "LAB_ONLY", utc: new Date().toISOString(), phase,
    url: page.url(), title: await page.title(), viewport: page.viewportSize(), actions, errors,
    observation, displayed: await managed.innerText()
  }, null, 2));
  console.log(JSON.stringify({ phase, actions, errors, desired: observation.snapshot.desired?.revision,
    applied: observation.snapshot.applied?.revision, sessions: observation.snapshot.lastObservation?.sessions?.length }));
  async function detail() {
    const response = await page.request.get(new URL("/api/v1/managed-adapters/KVP-SPEED8-CLI", page.url()).href);
    assert.equal(response.status(), 200);
    return response.json();
  }
} catch (error) {
  await page.screenshot({ path: resolve(evidence, "web-" + phase + "-failure.png") }).catch(() => {});
  console.error((await page.locator("body").innerText()).slice(-6000));
  throw error;
} finally { await browser.close(); }

async function until(check, seconds) {
  const end = Date.now() + seconds * 1000;
  while (Date.now() < end) { if (await check()) return; await new Promise(resolve => setTimeout(resolve, 1000)); }
  throw new Error("Le résultat natif attendu n’a pas été observé.");
}
