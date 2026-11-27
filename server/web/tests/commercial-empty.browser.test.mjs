// Real browser and real loopback commercial API. The legacy administrator token
// fixture is independent of the Windows installer, policy authority and VPN engine.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { once } from "node:events";
import { createServer } from "vite";
import { createServer as createPortProbe } from "node:net";

const env = { ...process.env, DOTNET_GENERATE_ASPNET_CERTIFICATE: "false", DOTNET_CLI_TELEMETRY_OPTOUT: "1" };
const playwright = process.env.KVP_PLAYWRIGHT_MODULE;
const api = process.env.KVP_NEUTRAL_API_DLL;
const initializer = process.env.KVP_NEUTRAL_TEST_INIT_DLL;
const evidence = process.env.KVP_NEUTRAL_EVIDENCE;
const dataRoot = process.env.KVP_NEUTRAL_DATA_ROOT ?? resolve(".tmp");

test("commercial console saves a hub, password accounts and ACL through its real API and retains them after restart", {
  skip: !playwright || !api || !initializer, timeout: 120_000,
}, async t => {
  const { chromium } = await import(pathToFileURL(playwright).href);
  await mkdir(dataRoot, { recursive: true });
  const scratch = await mkdtemp(resolve(dataRoot, "kvp-console-"));
  const data = resolve(scratch, "data");
  if (evidence) await mkdir(evidence, { recursive: true });
  let backend, browser, vite;
  async function stop() {
    await vite?.close();
    vite = undefined;
    if (backend && backend.exitCode === null && backend.signalCode === null) {
      const exited = once(backend, "exit");
      backend.kill();
      await exited;
    }
    backend = undefined;
  }
  t.after(async () => {
    try { await browser?.close(); } finally {
      try { await stop(); } finally { await rm(scratch, { recursive: true, force: true }); }
    }
  });

  const setup = spawn("dotnet", [initializer, "--initialize-browser-fixture", data], { windowsHide: true, stdio: ["ignore", "ignore", "inherit"], env });
  assert.equal((await once(setup, "exit"))[0], 0, "initialize isolated administrator fixture");
  const tokenFile = resolve(data, "browser-fixture.token");
  const credential = await readFile(tokenFile, "utf8");
  const probe = createPortProbe();
  await new Promise((accept, reject) => { probe.once("error", reject); probe.listen(0, "127.0.0.1", accept); });
  const frontendPort = probe.address().port;
  await new Promise(accept => probe.close(accept));
  const origin = `http://127.0.0.1:${frontendPort}`;

  async function start() {
    backend = spawn("dotnet", [api, "--data-dir", data, "--management-url", "http://127.0.0.1:0",
      "--console-origin", origin, "--admin-token-file", tokenFile, "--administrator-id", "fixture-administrator"],
      { windowsHide: true, env, stdio: ["ignore", "pipe", "pipe"] });
    backend.stderr.resume();
    const apiOrigin = await new Promise((accept, reject) => {
      let output = "";
      const timeout = setTimeout(() => reject(new Error("API startup deadline exceeded")), 20_000);
      backend.once("error", error => { clearTimeout(timeout); reject(error); });
      backend.once("exit", code => { clearTimeout(timeout); reject(new Error(`API early exit ${code}`)); });
      backend.stdout.on("data", chunk => {
        output = (output + chunk).slice(-8192);
        const endpoint = output.match(/Now listening on: (http:\/\/127\.0\.0\.1:\d+)/)?.[1];
        if (endpoint) { clearTimeout(timeout); accept(endpoint); }
      });
    });
    vite = await createServer({ cacheDir: resolve(scratch, "vite-cache"),
      server: { host: "127.0.0.1", port: frontendPort, strictPort: true, proxy: { "/api": apiOrigin } }, logLevel: "silent" });
    await vite.listen();
  }

  await start();
  browser = await chromium.launch({ headless: true, executablePath: process.env.KVP_BROWSER_EXE });
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const errors = [];
  const policyWrites = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (request.method() === "POST" && path !== "/api/v1/policy-authoring/certificate/import" &&
        (path.startsWith("/api/v1/policy-authoring/") || path.startsWith("/api/v1/engine-setup/policy/")))
      policyWrites.push(path);
  });
  page.setDefaultTimeout(10_000);
  const button = (name, parent = page) => parent.getByRole("button", { name, exact: true });
  async function signIn() {
    const product = page.waitForResponse(response => new URL(response.url()).pathname === "/api/v1/product");
    await page.goto(origin);
    try {
      assert.equal((await product).status(), 200);
      await page.getByText("Connexion avancée avec le jeton existant", { exact: true }).click();
    } catch (error) {
      throw new Error(`Console startup failed: ${errors.join(" | ") || "no captured JavaScript error"}`, { cause: error });
    }
    await page.getByLabel("Jeton administrateur", { exact: true }).fill(credential);
    await button("Se connecter").click();
    await page.getByRole("navigation", { name: "Navigation principale" }).waitFor();
  }
  async function submit(method, path, action) {
    const response = page.waitForResponse(response => response.request().method() === method && new URL(response.url()).pathname === path);
    await action.click();
    assert.equal((await response).status(), 200, `${method} ${path}`);
  }
  const readConfig = async () => {
    const response = await page.request.get(origin + "/api/v1/configuration", { headers: { Authorization: `Bearer ${credential}` } });
    assert.equal(response.status(), 200);
    return response.json();
  };
  await signIn();
  assert.equal(await page.title(), "Kermaria VPN");
  const initial = await readConfig();
  assert.equal(initial.revision, 0);
  const initializeProtection = (body, authenticated = true) => page.request.post(origin + "/api/v1/engine-setup/initial-protection", {
    headers: authenticated ? { Authorization: `Bearer ${credential}` } : {},
    data: body,
  });
  const initialRequest = { organizationId: "missing", expectedConfigurationRevision: 0, confirmLocalCustody: true };
  assert.equal((await initializeProtection(initialRequest, false)).status(), 401);
  const missingHub = await initializeProtection(initialRequest);
  assert.equal(missingHub.status(), 409);
  assert.equal((await missingHub.json()).error, "initial_protection_requires_hub");
  for (const name of ["organizations", "hubs", "addressPools", "routes", "acl", "transports", "modules", "pkiProviders", "trustAnchors"])
    assert.deepEqual(initial[name], [], name);
  assert.equal(await button("Politiques signées").isVisible(), false);
  await button("Hubs virtuels").click();
  await button("Créer un hub").click();
  const hubDialog = page.getByRole("dialog");
  await hubDialog.getByLabel("Nom du hub").fill("Hub de la recette locale");
  await hubDialog.getByLabel("Nom de l’organisation").fill("Organisation de test");
  await submit("PUT", "/api/v1/configuration", button("Créer", hubDialog));
  await page.getByRole("heading", { name: "Hub de la recette locale" }).waitFor();
  const configurationWithHub = await readConfig();
  const hub = configurationWithHub.hubs[0];
  assert.equal(hub.name, "Hub de la recette locale");
  await button("Authentification").click();
  await page.getByRole("heading", { name: "Fournisseur RADIUS" }).waitFor();
  assert.equal(await page.getByLabel("Serveur RADIUS", { exact: true }).inputValue(), "");
  assert.equal(await button("Enregistrer le fournisseur").isDisabled(), true);
  assert.equal(await button("Tester le transport").count(), 0);
  await button("Utilisateurs").click();
  const protection = { organizationId: hub.organizationId, expectedConfigurationRevision: configurationWithHub.revision, confirmLocalCustody: true };
  const unconfirmed = await initializeProtection({ ...protection, confirmLocalCustody: false });
  assert.equal(unconfirmed.status(), 409);
  assert.equal((await unconfirmed.json()).error, "initial_protection_confirmation_required");
  const stale = await initializeProtection({ ...protection, expectedConfigurationRevision: 0 });
  assert.equal(stale.status(), 409);
  assert.equal((await stale.json()).error, "configuration_revision_changed");
  await mkdir(resolve(data, "engine-preparation-fixture"));
  const previousSetup = await initializeProtection(protection);
  assert.equal(previousSetup.status(), 409);
  assert.equal((await previousSetup.json()).error, process.platform === "win32" ? "initial_protection_existing_trust" : "windows_required");
  await assert.rejects(stat(resolve(data, "policy-authority")), { code: "ENOENT" });
  const accountsPath = `/api/v1/local-hub-accounts/${hub.organizationId}/${hub.id}`;
  const radiusFixture = spawn("dotnet", [initializer, "--browser-radius-provider-fixture", data, hub.organizationId, hub.id],
    { windowsHide: true, stdio: ["ignore", "ignore", "inherit"], env });
  assert.equal((await once(radiusFixture, "exit"))[0], 0);
  await button("Créer un utilisateur").click();
  const radiusDialog = page.getByRole("dialog");
  await radiusDialog.getByLabel("Type d’authentification").selectOption("radius");
  await radiusDialog.getByLabel("Identifiant", { exact: true }).fill("compte-radius");
  await radiusDialog.getByLabel("Identifiant chez le fournisseur (facultatif)").fill("compte@radius.example");
  assert.equal(await radiusDialog.locator('input[type="password"]').count(), 0);
  await submit("PUT", accountsPath, button("Enregistrer", radiusDialog));
  await page.getByRole("row").filter({ hasText: "compte-radius" }).getByRole("cell", { name: "RADIUS", exact: true }).waitFor();
  const certificateFixture = spawn("dotnet", [initializer, "--browser-client-certificate-fixture", data],
    { windowsHide: true, stdio: ["ignore", "ignore", "inherit"], env });
  assert.equal((await once(certificateFixture, "exit"))[0], 0);
  await button("Créer un utilisateur").click();
  const bothProofs = page.getByRole("dialog");
  assert.equal(await bothProofs.getByLabel("Type d’authentification").locator('option[value="signed_certificate"]').isDisabled(), true);
  await bothProofs.getByLabel("Type d’authentification").selectOption("certificate_password");
  await bothProofs.getByLabel("Identifiant", { exact: true }).fill("compte-certificat");
  await fillPassword("Mot de passe", bothProofs);
  assert.equal(await button("Enregistrer", bothProofs).isDisabled(), true);
  await bothProofs.getByLabel("Certificat client public (DER)", { exact: true }).setInputFiles(resolve(data, "browser-client.cer"));
  await bothProofs.getByText("Certificat associé à ce compte.", { exact: true }).waitFor();
  await submit("PUT", accountsPath, button("Enregistrer", bothProofs));
  await page.getByRole("row").filter({ hasText: "compte-certificat" })
    .getByRole("cell", { name: "Certificat et mot de passe", exact: true }).waitFor();
  // Fixture advertises a configured certificate listener. The account write and
  // readback below use the real API; the browser fixture has no installed engine.
  const fixtureAuthorityPath = "**/certificate-authority";
  await page.route(fixtureAuthorityPath, route => route.fulfill({ json: {
    configured: true, organizationId: hub.organizationId, hubId: hub.id,
    authoritySha256: "a".repeat(64), subject: "Autorité de recette"
  } }));
  await button("Créer un utilisateur").click();
  const signedAccount = page.getByRole("dialog");
  await signedAccount.getByLabel("Type d’authentification").selectOption("signed_certificate");
  await signedAccount.getByLabel("Identifiant", { exact: true }).fill("compte-certificat-signe");
  await signedAccount.getByLabel("Nom commun exact du certificat").fill("Certificat de recette");
  assert.equal(await signedAccount.locator('input[type="password"], input[type="file"]').count(), 0);
  await submit("PUT", accountsPath, button("Enregistrer", signedAccount));
  await page.getByRole("row").filter({ hasText: "compte-certificat-signe" })
    .getByRole("cell", { name: "Certificat signé", exact: true }).waitFor();
  await page.unroute(fixtureAuthorityPath);

  await button("Groupes et accès").click();
  await button("Créer un groupe local").click();
  const groupDialog = page.getByRole("dialog");
  assert.equal(await groupDialog.getByLabel("Identifiant", { exact: true }).count(), 0);
  await groupDialog.getByLabel("Nom", { exact: true }).fill("Groupe recette");
  await submit("PUT", accountsPath, button("Enregistrer", groupDialog));
  await page.getByRole("cell", { name: "Groupe recette", exact: true }).waitFor();
  await button("Utilisateurs").click();

  await button("Créer un utilisateur").click();
  const userDialog = page.getByRole("dialog");
  await userDialog.getByLabel("Identifiant", { exact: true }).fill("compte-recette");
  await userDialog.getByText("Informations facultatives", { exact: true }).click();
  await userDialog.getByLabel("Nom complet", { exact: true }).fill("Compte de la recette");
  await userDialog.getByLabel("Description", { exact: true }).fill("Identité locale de test");
  await userDialog.getByText("Groupes et droits du compte", { exact: true }).click();
  await userDialog.getByRole("checkbox", { name: "Groupe recette", exact: true }).check();
  async function fillPassword(label, dialog = userDialog) {
    const password = randomBytes(24).toString("hex");
    await dialog.getByLabel(label, { exact: true }).fill(password);
    await dialog.getByLabel("Confirmer le mot de passe", { exact: true }).fill(password);
  }
  await fillPassword("Mot de passe");
  assert.equal(await userDialog.locator('input[type="file"]').count(), 0);
  await submit("PUT", accountsPath, button("Enregistrer", userDialog));
  await page.getByText(/Compte enregistré/).waitFor();
  const account = page.getByRole("row").filter({ hasText: "compte-recette" });
  await account.waitFor();
  await button("Modifier", account).click();
  await userDialog.getByText("Informations facultatives", { exact: true }).click();
  assert.equal(await userDialog.getByLabel("Description", { exact: true }).inputValue(), "Identité locale de test");
  await fillPassword("Nouveau mot de passe (facultatif)");
  await submit("PUT", accountsPath, button("Enregistrer", userDialog));
  await userDialog.waitFor({ state: "hidden" });

  await button("Groupes et accès").click();
  const localGroup = page.getByRole("row").filter({ hasText: "Groupe recette" });
  await button("Modifier", localGroup).click();
  const rightsDialog = page.getByRole("dialog", { name: "Modifier le groupe local" });
  await rightsDialog.getByLabel("Accès Ethernet (L2)").selectOption("allow");
  const groupPreparationPath = "/api/v1/policy-authoring/local-rights/prepare-current";
  const [groupPreparation] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname === groupPreparationPath),
    submit("PUT", accountsPath, button("Enregistrer", rightsDialog)),
  ]);
  assert.equal(groupPreparation.status(), 409);
  assert.equal((await groupPreparation.json()).error, "local_rights_engine_unavailable");
  await page.getByText("Les droits du groupe restent à appliquer.", { exact: true }).waitFor();
  const groupSnapshot = await page.request.get(origin + accountsPath, { headers: { Authorization: `Bearer ${credential}` } }).then(response => response.json());
  const inherited = groupSnapshot.accounts.find(item => item.username === "compte-recette");
  assert.equal(inherited.effective.find(mode => mode.mode === "l2").allowed, true);
  const groupRequest = { organizationId: hub.organizationId, hubId: hub.id, accountRevision: groupSnapshot.revision,
    group: { groupId: inherited.groupIds[0], accounts: [{ subjectId: inherited.subjectId, previousModes: [], nextModes: ["l2"] }] } };
  assert.deepEqual(groupPreparation.request().postDataJSON(), groupRequest);

  // Simulate only the external engine observation and publication to verify the browser's retry and consent.
  const localApplication = `${origin}${accountsPath}/application`;
  const groupConfirmPath = `${origin}/api/v1/policy-authoring/local-rights/confirm`;
  const policyHash = "b".repeat(64), reviewHash = "c".repeat(64);
  const otherAccount = groupSnapshot.accounts.find(item => item.username === "compte-certificat-signe");
  let groupObserved = false, groupConfirm;
  await page.route(localApplication, route => route.fulfill({ json: { desiredRevision: groupSnapshot.revision, state: "pending",
    observationState: "observed", reason: "signed_rights_differ", policyRevision: groupObserved ? "2" : "1", policySha256: policyHash,
    differences: [{ subjectId: otherAccount.subjectId, username: otherAccount.username, change: "remove", mode: "l2" },
      ...(!groupObserved ? [{ subjectId: inherited.subjectId, username: inherited.username, change: "add", mode: "l2" }] : [])] } }));
  await page.route(origin + groupPreparationPath, route => {
    assert.deepEqual(route.request().postDataJSON(), groupRequest);
    return route.fulfill({ json: { hubId: hub.id, accountRevision: groupSnapshot.revision, baseRevision: 1,
      changes: [{ ...groupRequest.group.accounts[0], username: inherited.username, portId: 20 }],
      blockers: [], removedRules: [], physicalBridgeVlans: [37],
      review: { revision: 2, expiresAt: 1900000000, policySha256: policyHash, confirmationSha256: reviewHash,
        authorityId: "fixture-authority", trustSha256: "d".repeat(64) } } });
  });
  await page.route(groupConfirmPath, route => {
    groupConfirm = route.request().postDataJSON();
    groupObserved = true;
    return route.fulfill({ json: { policySha256: policyHash, historyPath: "fixture", serverApplication: "pending" } });
  });
  page.once("dialog", async dialog => {
    assert.match(dialog.message(), /réseaux physiques des VLAN 37/);
    await dialog.dismiss();
  });
  await button("Appliquer les droits", localGroup).click();
  await page.getByText("Les droits du groupe restent à appliquer.", { exact: true }).waitFor();
  assert.equal(groupConfirm, undefined);
  page.once("dialog", dialog => dialog.accept());
  await button("Appliquer les droits", localGroup).click();
  await page.getByText("Le moteur confirme les droits du groupe.", { exact: true }).waitFor();
  assert.deepEqual(groupConfirm, { confirmationSha256: reviewHash, applyToEngine: true, acceptPhysicalBridgeMembership: true });
  await page.unroute(localApplication);
  await page.unroute(origin + groupPreparationPath);
  await page.unroute(groupConfirmPath);
  await button("Utilisateurs").click();
  await account.waitFor();

  page.once("dialog", dialog => dialog.accept());
  const [disabledPreparation] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname === groupPreparationPath),
    submit("PUT", accountsPath, button("Désactiver", account)),
  ]);
  assert.equal(disabledPreparation.request().postDataJSON().revokeLocalSubjectId, inherited.subjectId);
  assert.equal(disabledPreparation.status(), 409);
  await account.getByText("Désactivé", { exact: true }).waitFor();

  await button("Réseau et VLAN").click();
  await page.getByText("Réseau des comptes locaux", { exact: true }).click();
  const networkPath = `/api/v1/policy-authoring/local-network/${hub.organizationId}/${hub.id}`;
  await page.getByLabel("VLAN", { exact: true }).fill("37");
  await page.getByLabel(/Créer le segment Ethernet si ce VLAN est libre/).check();
  await page.getByLabel(/Proposer l’accès Ethernet à ce VLAN/).check();
  await submit("PUT", networkPath, button("Enregistrer le réglage réseau"));
  await page.getByText("Réglage réseau enregistré.", { exact: true }).waitFor();
  const [unavailableBridge] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname.endsWith("/bridge-options"), { timeout: 10_000 }),
    button("Créer un pont").click(),
  ]);
  assert.equal(unavailableBridge.status(), 409);
  await page.getByText(/Configurez et démarrez le moteur VPN avant de créer le pont/).waitFor();
  const runtimePorts = `${origin}/api/v1/administration/ports`;
  await page.route(runtimePorts, route => route.fulfill({ json: { available: true, source: "engine_status", organizations: [{
    organizationId: hub.organizationId, state: "observed", data: { bridges: [{ hubId: hub.id, portId: 7, vlanId: 37,
      interfaceId: "b9612b15-de1c-47b3-9334-fdf681f7e2d0", state: "idle", counters: null,
      trunk: { allowedVlans: [37, 38], nativeVlan: null } }] } }] } }));
  await page.getByRole("heading", { name: "Ponts physiques" }).locator("..").getByRole("button", { name: "Actualiser" }).click();
  await page.getByText("Trunk · VLAN 37, 38", { exact: true }).waitFor();
  await page.getByText("Trames non taggées refusées.", { exact: true }).waitFor();
  await page.unroute(runtimePorts);
  const bridgeOptionsPath = `${origin}/api/v1/hubs/${hub.organizationId}/${hub.id}/bridge-options`;
  const trunkAdapter = "b9612b15-de1c-47b3-9334-fdf681f7e2d0";
  const offlineAdapter = "0a26befe-7478-4d2b-89a2-13404de3a027";
  await page.route(bridgeOptionsPath, route => route.fulfill({ json: { organizationId: hub.organizationId, hubId: hub.id,
    accountRevision: "1", policyRevision: "1", policySha256: "b".repeat(64),
    segments: [{ vlanId: 37, clients: [{ portId: 5, kind: "account", name: "Compte un" }] },
      { vlanId: 38, clients: [{ portId: 8, kind: "account", name: "Compte deux" }] }],
    interfaces: [{ interfaceId: trunkAdapter, name: "Carte de recette", state: "Up" }],
    existingBridges: [{ vlanId: 45, portId: 15, interfaceId: offlineAdapter, currentInterface: null,
      trunk: { allowedVlans: [45, 46], nativeVlan: null },
      segments: [{ vlanId: 45, clients: [{ portId: 12, kind: "account", name: "Accès de recette" }] }, { vlanId: 46, clients: [] }] }] } }));
  await button("Créer un pont").click();
  const createTrunk = page.getByRole("region", { name: "Créer un pont physique" });
  await createTrunk.getByRole("combobox", { name: "Mode du pont" }).selectOption("trunk");
  await createTrunk.getByRole("checkbox", { name: "VLAN 37", exact: true }).check();
  await createTrunk.getByRole("checkbox", { name: "VLAN 38", exact: true }).check();
  await createTrunk.getByRole("combobox", { name: "VLAN natif" }).selectOption("38");
  await createTrunk.getByRole("combobox", { name: "Carte réseau" }).selectOption(trunkAdapter);
  await createTrunk.getByRole("checkbox", { name: /Je confirme le raccordement/ }).check();
  const [trunkPreparation] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname.endsWith("/local-rights/prepare-current")),
    button("Préparer", createTrunk).click(),
  ]);
  assert.deepEqual(trunkPreparation.request().postDataJSON().bridge, { hubId: hub.id, vlanId: 37,
    interfaceId: trunkAdapter, acknowledgedClientPorts: [5, 8], acknowledgedNetworkConnection: true,
    trunk: { allowedVlans: [37, 38], nativeVlan: 38 } });
  assert.equal(trunkPreparation.status(), 409);
  assert.equal((await trunkPreparation.json()).error, "local_rights_engine_unavailable");
  await button("Modifier ou retirer un pont").click();
  const manageBridge = page.getByRole("region", { name: "Gérer un pont physique" });
  await manageBridge.getByRole("combobox", { name: "Pont à gérer" }).selectOption("15");
  await manageBridge.getByRole("combobox", { name: "Action sur le pont" }).selectOption("remove");
  assert.equal(await manageBridge.getByRole("combobox", { name: "Carte réseau" }).count(), 0);
  await manageBridge.getByRole("checkbox", { name: /Je confirme la coupure/ }).check();
  const [removePreparation] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname.endsWith("/local-rights/prepare-current")),
    button("Préparer", manageBridge).click(),
  ]);
  assert.deepEqual(removePreparation.request().postDataJSON().bridge, { hubId: hub.id, vlanId: 45,
    interfaceId: offlineAdapter, acknowledgedClientPorts: [12], acknowledgedNetworkConnection: true, existingPortId: 15, remove: true });
  assert.equal(removePreparation.status(), 409);
  assert.equal((await removePreparation.json()).error, "local_rights_engine_unavailable");
  await page.unroute(bridgeOptionsPath);
  await button("Utilisateurs").click();
  await button("Créer un utilisateur").click();
  await userDialog.getByLabel("Identifiant", { exact: true }).fill("compte-ethernet");
  assert.equal(await userDialog.getByLabel("Accès Ethernet · VLAN 37", { exact: true }).isChecked(), true);
  await fillPassword("Mot de passe");
  const preview = page.waitForResponse(response => new URL(response.url()).pathname === "/api/v1/policy-authoring/local-rights/prepare-current");
  await submit("PUT", accountsPath, button("Enregistrer", userDialog));
  const unavailable = await preview;
  assert.equal(unavailable.status(), 409);
  assert.equal((await unavailable.json()).error, "local_rights_engine_unavailable");
  await page.getByText(/Droits en attente. Vérifiez que le moteur VPN est configuré/).waitFor();
  const savedAccounts = await page.request.get(origin + accountsPath, { headers: { Authorization: `Bearer ${credential}` } });
  const ethernet = (await savedAccounts.json()).accounts.find(item => item.username === "compte-ethernet");
  assert.deepEqual(ethernet.groupIds, []);
  assert.deepEqual(ethernet.allowModes, ["l2"]);
  const ethernetRow = page.getByRole("row").filter({ hasText: "compte-ethernet" });
  await button("Exporter le profil", ethernetRow).click();
  const exportDialog = page.getByRole("dialog", { name: /Exporter le profil VPN/ });
  await exportDialog.getByLabel("Adresse IPv4 du serveur utilisée par le client").fill("192.0.2.15");
  await exportDialog.getByLabel("Nom DNS du certificat serveur").fill("vpn.example.test");
  const [exportResponse] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname.endsWith("/profile"), { timeout: 10_000 }),
    button("Télécharger le profil VPN", exportDialog).click()
  ]);
  assert.equal(exportResponse.status(), 409);
  await exportDialog.getByRole("alert").filter({ hasText: /L’observation du moteur VPN est indisponible/ }).waitFor();
  await button("Fermer", exportDialog).click();

  await button("Règles de trafic").click();
  await button("Ajouter").click();
  await page.getByRole("combobox", { name: /^Action/ }).selectOption("deny");
  await page.getByRole("combobox", { name: /^Protocole/ }).selectOption("tcp");
  await page.getByLabel("Source CIDR", { exact: true }).fill("192.0.2.0/24");
  await page.getByLabel("Destination CIDR", { exact: true }).fill("198.51.100.0/24");
  await submit("PUT", "/api/v1/configuration", button("Enregistrer"));
  await page.getByRole("cell", { name: "192.0.2.0/24" }).waitFor();
  await page.getByRole("status").filter({ hasText: "Non configuré" }).waitFor();

  await button("Journaux").click();
  await page.getByText("Modification des règles de trafic du hub", { exact: true }).waitFor();
  assert.equal((await page.request.get(origin + "/api/v1/administration/configuration-audit")).status(), 401);
  await button("Hubs virtuels").click();
  if (evidence) await page.screenshot({ path: resolve(evidence, "hubs-desktop.png") });
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  if (evidence) await page.screenshot({ path: resolve(evidence, "hubs-mobile.png") });
  await page.setViewportSize({ width: 1440, height: 900 });

  await stop();
  await start();
  await signIn();
  const restarted = await readConfig();
  assert.equal(restarted.hubs[0].id, hub.id);
  assert.equal(restarted.acl[0].hubId, hub.id);
  const network = await page.request.get(origin + networkPath, { headers: { Authorization: `Bearer ${credential}` } });
  assert.deepEqual(await network.json().then(({ vlanId, createSegment, canApplyNewAccounts }) => ({ vlanId, createSegment, canApplyNewAccounts })),
    { vlanId: 37, createSegment: true, canApplyNewAccounts: true });
  await button("Hubs virtuels").click();
  await button("Gérer Hub de la recette locale").click();
  await page.getByRole("row").filter({ hasText: "compte-radius" }).getByRole("cell", { name: "RADIUS", exact: true }).waitFor();
  await page.getByRole("row").filter({ hasText: "compte-certificat" })
    .getByRole("cell", { name: "Certificat et mot de passe", exact: true }).waitFor();
  await page.getByRole("row").filter({ hasText: "compte-certificat-signe" })
    .getByRole("cell", { name: "Certificat signé", exact: true }).waitFor();
  await account.getByText("Désactivé", { exact: true }).waitFor();
  await account.getByText("Compte de la recette", { exact: true }).waitFor();
  await button("Sessions").click();
  await page.getByRole("alert").filter({ hasText: /Moteur non configuré/ }).waitFor();
  const accountResponse = await page.request.get(origin + accountsPath, { headers: { Authorization: `Bearer ${credential}` } });
  const certificateAccount = (await accountResponse.json()).accounts.find(item => item.username === "compte-certificat-signe");
  const sessionPath = `${origin}/api/v1/hubs/${hub.organizationId}/${hub.id}/sessions`;
  const initialGeneration = "b".repeat(32), replacementGeneration = "c".repeat(32);
  let activeGeneration = initialGeneration;
  const disconnects = [];
  await page.route(sessionPath, route => route.fulfill({ json: {
    available: true, source: "engine", revision: "1", sessions: !activeGeneration ? [] : [{
      hubId: hub.id, portId: 7, generation: activeGeneration, state: "admitted", layer: "L2",
      identity_type: "certificate", certificateThumbprint: "a".repeat(64), certificate_sha256: "a".repeat(64),
      local_account_id: certificateAccount.subjectId,
    }],
  } }));
  await page.route(`${sessionPath}/disconnect`, route => {
    disconnects.push(route.request().postDataJSON());
    if (disconnects.length === 2) {
      activeGeneration = replacementGeneration;
      return route.fulfill({ json: { available: true, source: "engine", result: "replayed" } });
    }
    if (disconnects.length === 3) activeGeneration = "";
    return route.abort("failed");
  });
  await button("Actualiser les sessions").click();
  const namedSession = page.getByRole("row").filter({ hasText: "compte-certificat-signe" });
  assert.equal(await namedSession.getByRole("cell", { name: "L2" }).textContent(), "L2");
  const disconnect = async () => {
    page.once("dialog", async dialog => {
      assert.match(dialog.message(), /compte-certificat-signe/);
      await dialog.accept();
    });
    await button("Déconnecter", namedSession).click();
  };
  await disconnect();
  await page.getByRole("alert").filter({ hasText: /session ciblée est encore active/ }).waitFor();
  await disconnect();
  await page.getByText("Le moteur confirme la déconnexion.", { exact: true }).waitFor();
  assert.equal(disconnects[0].generation, initialGeneration);
  assert.deepEqual(disconnects[1], disconnects[0]);
  await disconnect();
  await page.getByText("La session ciblée n’est plus active.", { exact: true }).waitFor();
  assert.equal(disconnects[2].generation, replacementGeneration);
  assert.notEqual(disconnects[2].idempotencyKey, disconnects[0].idempotencyKey);
  assert.equal(await page.getByText("Le moteur confirme la déconnexion.", { exact: true }).count(), 0);

  const directoryPath = `**/api/v1/directory-authentication/${hub.organizationId}/users?query=recette`;
  const adSubject = "S-1-5-21-1-2-3-1001";
  await page.route(directoryPath, route => route.fulfill({ json: { available: true, source: "active_directory", authorizationCreated: false, organizationId: hub.organizationId,
    users: [{ subjectId: adSubject, enabled: true, principal: "recette@example.test", displayName: "Compte AD de recette" }] } }));
  await button("Utilisateurs").click();
  await button("Créer un utilisateur").click();
  await page.getByRole("dialog").getByLabel("Type d’authentification").selectOption("ad");
  await button("Choisir dans Active Directory", page.getByRole("dialog")).click();
  const attachments = page.getByRole("region", { name: "Liaisons VPN par utilisateur" });
  await attachments.getByLabel("Rechercher un utilisateur AD par nom").fill("recette");
  await button("Rechercher un utilisateur", attachments).click();
  await attachments.getByRole("combobox", { name: /^Utilisateur AD/ }).selectOption(adSubject);
  assert.equal(await attachments.getByRole("combobox", { name: /^Groupe de sécurité AD/ }).inputValue(), "");
  await attachments.getByLabel("VLAN", { exact: true }).fill("37");
  assert.equal(await attachments.getByLabel("Adresse MAC source").isVisible(), false);
  await attachments.getByRole("checkbox", { name: "Autoriser L2" }).check();
  await attachments.getByRole("checkbox", { name: /Raccorder au segment Ethernet du VLAN/ }).check();
  const attachmentsPath = `/api/v1/policy-authoring/managed-attachments/${hub.organizationId}/${hub.id}`;
  await submit("PUT", attachmentsPath, button("Enregistrer les liaisons", attachments));
  await attachments.getByText(/Leur application au moteur reste à confirmer/).waitFor();
  const attached = await page.request.get(origin + attachmentsPath, { headers: { Authorization: `Bearer ${credential}` } });
  const attachmentsSaved = await attached.json();
  const [directAccount] = attachmentsSaved.attachments;
  assert.equal(directAccount.kind, "ad");
  assert.equal(directAccount.identityId, adSubject);
  assert.equal(directAccount.groupSid ?? null, null);
  assert.match(directAccount.sourceMac, /^[0-9a-f][26ae](?::[0-9a-f]{2}){5}$/);
  const verifyAttachments = `${origin}${attachmentsPath}/application`;
  const actualApplication = await page.request.get(verifyAttachments, { headers: { Authorization: `Bearer ${credential}` } });
  assert.deepEqual(await actualApplication.json().then(({ state, desiredRevision }) => ({ state, desiredRevision })),
    { state: "not_configured", desiredRevision: attachmentsSaved.revision });
  const preparePath = `${origin}/api/v1/policy-authoring/local-rights/prepare-current`;
  const stalePreparation = await page.request.post(preparePath, { headers: { Authorization: `Bearer ${credential}`, Origin: origin },
    data: { organizationId: hub.organizationId, hubId: hub.id, accountRevision: "1", managedAttachmentRevision: "999999" } });
  assert.equal((await stalePreparation.json()).error, "managed_attachments_changed");
  const mixedPreparation = await page.request.post(preparePath, { headers: { Authorization: `Bearer ${credential}`, Origin: origin },
    data: { organizationId: hub.organizationId, hubId: hub.id, accountRevision: "1", managedAttachmentRevision: attachmentsSaved.revision,
      aclConfigurationRevision: 1 } });
  assert.equal(mixedPreparation.status(), 400);

  // The engine accepts the reviewed configuration through a simulated response.
  let managedConfirmation;
  let attachmentApplied = false;
  let unrelatedChange = true;
  const policySha256 = "a".repeat(64), confirmationSha256 = "b".repeat(64);
  await page.route(verifyAttachments, route => route.fulfill({ json: { organizationId: hub.organizationId, hubId: hub.id,
    desiredRevision: attachmentsSaved.revision, state: attachmentApplied ? "applied" : "pending",
    reason: attachmentApplied ? "engine_attachments_match" : "engine_attachments_differ" } }));
  await page.route(preparePath, route => {
    const selection = route.request().postDataJSON();
    assert.equal(selection.managedAttachmentRevision, attachmentsSaved.revision);
    return route.fulfill({ json: { hubId: hub.id, accountRevision: selection.accountRevision, baseRevision: 1,
      managedAttachmentRevision: attachmentsSaved.revision, changes: [], blockers: [], removedRules: [], addedRules: [], addedBindings: [],
      managedChanges: { bindingsChanged: 1, bindingsRemoved: 0, vlanSegmentsChanged: true, ipAclChanged: unrelatedChange },
      physicalBridgeVlans: [37],
      review: { revision: 2, expiresAt: 4102444800, policySha256, confirmationSha256, authorityId: "fixture-authority", trustSha256: "c".repeat(64) } } });
  });
  await page.route(`${origin}/api/v1/policy-authoring/local-rights/confirm`, route => {
    managedConfirmation = route.request().postDataJSON();
    attachmentApplied = true;
    return route.fulfill({ json: { policySha256, historyPath: "fixture-history", serverApplication: "pending" } });
  });
  await button("Appliquer les liaisons enregistrées", attachments).click();
  await attachments.getByText(/D’autres changements sont en attente/).waitFor();
  assert.equal(managedConfirmation, undefined);
  unrelatedChange = false;
  page.once("dialog", async dialog => {
    assert.match(dialog.message(), /réseaux physiques reliés aux VLAN 37/);
    await dialog.accept();
  });
  await button("Appliquer les liaisons enregistrées", attachments).click();
  await attachments.getByRole("status").filter({ hasText: /Application au moteur.*Appliqué/ }).waitFor();
  assert.deepEqual(managedConfirmation, { confirmationSha256, applyToEngine: true, acceptPhysicalBridgeMembership: true });
  await button("Exporter le profil Active Directory", attachments).click();
  const directoryExport = page.getByRole("dialog", { name: /Exporter le profil VPN.*Active Directory/ });
  await directoryExport.getByLabel("Adresse IPv4 du serveur utilisée par le client").fill("192.0.2.15");
  await directoryExport.getByLabel("Nom DNS du certificat serveur").fill("vpn.example.test");
  assert.equal(await directoryExport.getByLabel(/Certificat client public/).count(), 0);
  const [directoryProfile] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname.endsWith(`/${adSubject}/profile`)),
    button("Télécharger le profil VPN", directoryExport).click(),
  ]);
  assert.equal(directoryProfile.request().postDataJSON().directoryAccount, true);
  assert.equal(directoryProfile.status(), 409);
  assert.equal((await directoryProfile.json()).error, "profile_engine_unavailable");
  await button("Fermer", directoryExport).click();

  const groupLookup = `**/api/v1/directory-authentication/${hub.organizationId}/groups?query=vpn`;
  const groupSid = "S-1-5-21-1-2-3-2001";
  await page.route(groupLookup, route => route.fulfill({ json: { available: true, source: "active_directory", authorizationCreated: false,
    organizationId: hub.organizationId, groups: [{ groupSid, displayName: "Utilisateurs VPN" }] } }));
  await button("Autoriser un groupe Active Directory", attachments).click();
  const directoryGroup = attachments.getByRole("group", { name: "Liaison 2", exact: true });
  await directoryGroup.getByLabel("Rechercher un groupe de sécurité AD par nom").fill("vpn");
  await button("Rechercher un groupe", directoryGroup).click();
  await directoryGroup.getByRole("combobox", { name: /^Groupe de sécurité AD/ }).selectOption(groupSid);
  await directoryGroup.getByLabel("VLAN", { exact: true }).fill("37");
  assert.equal(await directoryGroup.getByLabel("Adresse MAC source").count(), 0);
  const refusedConsent = await page.request.put(origin + attachmentsPath, { headers: { Authorization: `Bearer ${credential}`, Origin: origin,
    "X-Change-Reason": "Directory synchronization fixture" }, data: { expectedRevision: attachmentsSaved.revision, attachments: [directAccount,
      { kind: "ad_group", identityId: groupSid, sourceMac: "", vlanId: 37, allowedModes: ["l2"], joinedEthernet: true, automaticMembership: true }] } });
  assert.equal(refusedConsent.status(), 400);
  assert.equal((await refusedConsent.json()).error, "managed_group_refresh_consent_required");
  const missingBridgeConsent = await page.request.put(origin + attachmentsPath, { headers: { Authorization: `Bearer ${credential}`, Origin: origin,
    "X-Change-Reason": "Bridge scope consent fixture" }, data: { expectedRevision: attachmentsSaved.revision, confirmAutomaticMembership: true,
      attachments: [directAccount, { kind: "ad_group", identityId: groupSid, sourceMac: "", vlanId: 37, allowedModes: ["l2"],
        joinedEthernet: true, automaticMembership: true, automaticBridgeMembership: true }] } });
  assert.equal(missingBridgeConsent.status(), 400);
  assert.equal((await missingBridgeConsent.json()).error, "managed_automatic_bridge_consent_required");
  await directoryGroup.getByRole("checkbox", { name: "Synchroniser automatiquement les membres" }).check();
  await directoryGroup.getByRole("checkbox", { name: "Inclure le réseau physique du pont courant" }).check();
  const [unavailableSynchronization] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname === attachmentsPath && response.request().method() === "PUT"),
    (async () => {
      page.once("dialog", async dialog => { assert.match(dialog.message(), /réseaux physiques.*redémarrer/); await dialog.accept(); });
      await button("Enregistrer les liaisons", attachments).click();
    })(),
  ]);
  assert.equal(unavailableSynchronization.status(), 409);
  assert.equal(unavailableSynchronization.request().postDataJSON().confirmAutomaticMembership, true);
  assert.deepEqual(unavailableSynchronization.request().postDataJSON().confirmAutomaticBridgeGroups, [groupSid]);
  assert.equal((await unavailableSynchronization.json()).error, "managed_group_refresh_unavailable");
  await directoryGroup.getByRole("checkbox", { name: "Synchroniser automatiquement les membres" }).uncheck();
  const [unavailableGroup] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname === attachmentsPath && response.request().method() === "PUT"),
    button("Enregistrer les liaisons", attachments).click(),
  ]);
  assert.equal(unavailableGroup.status(), 400);
  assert.equal((await unavailableGroup.json()).error, "managed_directory_unavailable");
  await attachments.getByRole("alert").filter({ hasText: /L’annuaire n’a pas confirmé le groupe/ }).waitFor();
  const afterRefusal = await page.request.get(origin + attachmentsPath, { headers: { Authorization: `Bearer ${credential}` } });
  assert.equal((await afterRefusal.json()).revision, attachmentsSaved.revision);
  const memberPath = `${origin}${attachmentsPath}/directory-groups/${groupSid}/members`;
  const unsavedGroup = await page.request.get(`${memberPath}?revision=${attachmentsSaved.revision}`, { headers: { Authorization: `Bearer ${credential}` } });
  assert.equal(unsavedGroup.status(), 404);
  const unsignedRead = await page.request.get(`${memberPath}?revision=${attachmentsSaved.revision}`);
  assert.equal(unsignedRead.status(), 401);
  const wrongRevision = await page.request.get(`${memberPath}?revision=999999`, { headers: { Authorization: `Bearer ${credential}` } });
  assert.equal(wrongRevision.status(), 409);

  // A saved group and its live directory records are simulated for the browser.
  // The export request still uses the real API and must reject this unsaved snapshot.
  const groupRevision = String(Number(attachmentsSaved.revision) + 1);
  await page.route(origin + attachmentsPath, route => route.fulfill({ json: { revision: groupRevision,
    attachments: [{ kind: "ad_group", identityId: groupSid, groupDisplayName: "Utilisateurs VPN", sourceMac: "", vlanId: 37,
      allowedModes: ["l2"], joinedEthernet: true, automaticMembership: true, automaticBridgeMembership: true }], groupMemberCounts: { [groupSid]: 1 } } }));
  await page.unroute(verifyAttachments);
  let synchronizationPending = true;
  await page.route(verifyAttachments, route => route.fulfill({ json: { organizationId: hub.organizationId, hubId: hub.id,
    desiredRevision: groupRevision, state: synchronizationPending ? "pending" : "applied",
    reason: synchronizationPending ? "directory_group_refresh_in_progress" : "engine_attachments_match",
    automaticBridgeAuthorizationRequired: !synchronizationPending } }));
  await page.route(`${memberPath}?revision=${groupRevision}`, route => route.fulfill({ json: { organizationId: hub.organizationId,
    hubId: hub.id, revision: groupRevision, groupSid, members: [{ subjectId: adSubject, principal: "recette@example.test",
      displayName: "Membre VPN de recette", sourceMac: directAccount.sourceMac }] } }));
  await button("Retirer la liaison", directoryGroup).click();
  page.once("dialog", dialog => dialog.accept());
  await button("Recharger les liaisons", attachments).click();
  await attachments.getByText("Synchronisation des groupes AD en cours.", { exact: true }).waitFor();
  synchronizationPending = false;
  await button("Recharger les liaisons", attachments).click();
  await attachments.getByText(/Un pont a changé/).waitFor();
  assert.equal(await button("Confirmer le pont courant", attachments).isVisible(), true);
  await button("Exporter le profil d’un membre", attachments).click();
  const memberPicker = page.getByRole("dialog", { name: /Choisir un membre.*Utilisateurs VPN/ });
  await memberPicker.getByRole("combobox", { name: /Membre Active Directory/ }).selectOption({ label: "Membre VPN de recette · recette@example.test" });
  await button("Configurer le profil du membre", memberPicker).click();
  const memberExport = page.getByRole("dialog", { name: /Exporter le profil VPN.*Membre VPN de recette/ });
  await memberExport.getByLabel("Adresse IPv4 du serveur utilisée par le client").fill("192.0.2.15");
  await memberExport.getByLabel("Nom DNS du certificat serveur").fill("vpn.example.test");
  const [scopedProfile] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname.endsWith(`/${adSubject}/profile`)),
    button("Télécharger le profil VPN", memberExport).click(),
  ]);
  const profileRequest = scopedProfile.request().postDataJSON();
  assert.equal(profileRequest.directoryGroupSid, groupSid);
  assert.equal(profileRequest.managedAttachmentRevision, groupRevision);
  assert.equal(profileRequest.mode, "l2");
  assert.equal(scopedProfile.status(), 409);
  assert.equal((await scopedProfile.json()).error, "profile_group_membership_changed");
  await button("Fermer", memberExport).click();
  await page.unroute(groupLookup);
  await page.unroute(directoryPath);
  await page.getByLabel("Langue").selectOption("en");
  await page.getByRole("heading", { name: "Virtual hubs" }).waitFor();
  assert.equal(await page.locator("vite-error-overlay").count(), 0);
  const confirmPath = "/api/v1/policy-authoring/local-rights/confirm";
  assert.deepEqual(policyWrites, [
    ...Array(3).fill(groupPreparationPath), confirmPath, // Group save, cancelled retry, confirmed retry.
    ...Array(7).fill(groupPreparationPath), confirmPath, // Account withdrawal and existing network actions.
  ], "only the selected account, group and network actions request a signed preview");
  assert.deepEqual(errors, []);
});
