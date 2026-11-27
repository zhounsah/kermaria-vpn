import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { createServer } from "vite";

test("VPN setup confirms startup and restart, and requires consent for automatic settings", { skip: !process.env.KVP_PLAYWRIGHT_MODULE, timeout: 30000 }, async t => {
  const { chromium } = await import(pathToFileURL(process.env.KVP_PLAYWRIGHT_MODULE).href);
  const vite = await createServer({
    server: { host: "127.0.0.1", port: 0 },
    logLevel: "error",
    plugins: [{
      name: "setup-test-entry",
      configureServer(server) {
        server.middlewares.use("/setup-test", async (_request, response) => {
          response.setHeader("Content-Type", "text/html");
          response.end(await server.transformIndexHtml('/setup-test', '<html><head></head><body><div id="root"></div><script type="module" src="/setup-test-entry.jsx"></script></body></html>'));
        });
      },
      resolveId(id) { if (id === "/setup-test-entry.jsx") return "\0setup-test-entry.jsx"; },
      load(id) {
        if (id !== "\0setup-test-entry.jsx") return;
        return `import React from 'react';
import { createRoot } from 'react-dom/client';
import { LanguageProvider } from '/src/i18n.tsx';
import Wizard from '/src/EngineConfigurationWizard.tsx';
createRoot(document.getElementById('root')).render(React.createElement(LanguageProvider, null, React.createElement(Wizard, { organizationId: 'org-test', disabled: false, onClose: () => {} })));`;
      }
    }]
  });
  await vite.listen();
  const browser = await chromium.launch({ headless: true, executablePath: process.env.KVP_BROWSER_EXE });
  t.after(async () => { await browser.close(); await vite.close(); });
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  page.on("pageerror", error => console.error(error));
  page.on("console", message => { if (message.type() === "error") console.error(message.text()); });
  const first = "a".repeat(64), second = "b".repeat(64);
  let preparation, initialization, installation, restart;
  let managedFailure = false;
  let bootstrapCalls = 0;
  let engineVerified = false;
  let configurationPreserved = true;
  let autoStart = false;
  const autoStartChanges = [];
  let pendingCertificate, issuedCertificate;
  await page.route("**/api/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/engine-setup/initial-protection")) {
      initialization = route.request().postDataJSON();
      bootstrapCalls++;
      await route.fulfill({ json: { state: "ready_for_preparation", authorityId: "auth", engineApplied: false } });
      return;
    }
    if (path.endsWith("/provision/prepare")) {
      preparation = route.request().postDataJSON();
      if (managedFailure && preparation.managedProtection === "initial_local") {
        await route.fulfill({ status: 409, json: { error: "initial_protection_requires_hub" } });
        return;
      }
      await route.fulfill({ json: { ok: true, engineConfigPath: "C:\\fixture\\engine.json", serviceInstalled: false } });
      return;
    }
    if (path.endsWith("/provision/install")) {
      assert.equal(route.request().headers()["if-match"], "1");
      installation = route.request().postDataJSON();
      const renewalState = installation.acceptAutomaticRenewalRestart ? (engineVerified ? "scheduled" : "unconfirmed") : "not_requested";
      await route.fulfill({ json: { ok: true, serviceState: "Running", engineVerified, renewalState } });
      return;
    }
    if (path.endsWith("/provision/restart")) {
      restart = route.request().postDataJSON();
      await route.fulfill({ json: { ok: true, restarted: configurationPreserved, serviceState: "Running",
        configurationPreserved, engineVerified: configurationPreserved } });
      return;
    }
    if (path.endsWith("/provision/automatic-start")) {
      if (route.request().method() === "PUT") {
        const change = route.request().postDataJSON();
        autoStartChanges.push(change);
        autoStart = change.enabled;
      } else {
        assert.equal(new URL(route.request().url()).searchParams.get("organization"), "org-test");
      }
      await route.fulfill({ json: { state: autoStart ? "scheduled" : "disabled", enabled: autoStart, available: true } });
      return;
    }
    if (path.endsWith("/server-certificates/requests")) {
      if (route.request().method() === "GET") {
        await route.fulfill({ json: { requests: pendingCertificate ? [pendingCertificate] : [] } });
      } else {
        pendingCertificate = { ...route.request().postDataJSON(), createdAt: "2026-11-27T12:00:00Z",
          requestPem: "-----BEGIN CERTIFICATE REQUEST-----\nAQID\n-----END CERTIFICATE REQUEST-----" };
        await route.fulfill({ json: pendingCertificate });
      }
      return;
    }
    if (path.includes("/server-certificates/requests/") && path.endsWith("/certificate")) {
      assert.ok(path.includes(pendingCertificate.requestId));
      issuedCertificate = route.request().postDataJSON();
      if (issuedCertificate.certificateBase64 !== "AQID") {
        await route.fulfill({ status: 409, json: { error: "issued_certificate_does_not_match_request" } });
        return;
      }
      pendingCertificate = undefined;
      await route.fulfill({ json: { available: true, sha256: second, certificatePath: "C:\\fixture\\issued.der",
        chainValidationPerformed: true, activated: false } });
      return;
    }
    const data = path.endsWith("/configuration") ? { revision: 1 }
      : path.endsWith("/provision/info") ? { ok: true, serviceInstalled: false }
      : path.endsWith("/provision/checkpoint-provider") ? { available: true, identity: "c".repeat(64), organizationId: "org-test", authorityId: "auth", endpoint: "https://custodian.example/v1/checkpoint" }
      : path.endsWith("/policy-authoring/state") ? { authorities: initialization ? [{ authorityId: "auth", organizationId: "org-test", publicKeyPath: "key", enginePreparationReady: true, latestPublication: { revision: 1, historyPath: "history", documentPath: "policy", signaturePath: "sig", profileSha256: "profile", artifactIntegrityVerified: true }, independentTrust: { trustPath: "trust", trustSha256: "hash", checkpointPath: "checkpoint", pinsVerified: true, chainVerified: true } }] : [] }
      : path.endsWith("/server-certificates/select") ? { available: true, sha256: route.request().postDataJSON().sha256, certificatePath: "C:\\fixture\\server.der", activated: false }
      : { available: true, certificates: [first, second].map((sha256, index) => ({ sha256, subject: `Certificate ${index}`, issuer: "Fixture", notAfter: "2099-01-01T00:00:00Z" })) };
    await route.fulfill({ json: data });
  });
  await page.goto(`http://127.0.0.1:${vite.httpServer.address().port}/setup-test`);
  await page.getByText("Protection existante et options avancées", { exact: true }).click();
  const initialize = page.getByRole("button", { name: "Initialiser la protection du serveur" });
  page.once("dialog", dialog => dialog.dismiss());
  await initialize.click();
  assert.equal(initialization, undefined);
  page.once("dialog", dialog => dialog.accept());
  await initialize.click();
  await page.getByText("Protection initiale vérifiée. Vous pouvez préparer le service VPN.").waitFor();
  assert.deepEqual(initialization, { organizationId: "org-test", expectedConfigurationRevision: 1, confirmLocalCustody: true });
  await page.getByText("Protection existante et options avancées", { exact: true }).click();
  assert.equal(await page.getByLabel("Politique publiée et vérifiée").isVisible(), false);
  const selection = page.getByLabel("Certificat existant dans le magasin machine");
  const requestCertificate = page.getByText("Demander un certificat serveur", { exact: true });
  await requestCertificate.click();
  await page.getByLabel("Nom DNS utilisé par les clients VPN").fill("vpn.example.test");
  await page.getByRole("button", { name: "Créer la demande", exact: true }).click();
  const receiveDownload = page.waitForEvent("download");
  await page.getByRole("button", { name: "Télécharger la demande", exact: true }).click();
  assert.equal((await receiveDownload).suggestedFilename(), "vpn.example.test.csr");
  assert.equal(pendingCertificate.dnsName, "vpn.example.test");
  await requestCertificate.click();
  await requestCertificate.click();
  await page.getByLabel("Demande en cours").selectOption(pendingCertificate.requestId);
  const publicCertificate = page.getByLabel("Certificat public émis");
  const finish = page.getByRole("button", { name: "Installer et sélectionner le certificat" });
  await publicCertificate.setInputFiles({ name: "different.cer", mimeType: "application/pkix-cert", buffer: Buffer.from([4, 5]) });
  await finish.click();
  await page.getByRole("alert").filter({ hasText: /certificat public émis pour cette demande/ }).waitFor();
  await publicCertificate.setInputFiles({ name: "server.pem", mimeType: "application/x-pem-file",
    buffer: Buffer.from("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n") });
  await finish.click();
  await page.getByText("Certificat installé et sélectionné pour le moteur VPN.", { exact: true }).waitFor();
  assert.deepEqual(issuedCertificate, { certificateBase64: "AQID" });
  assert.equal(await selection.inputValue(), second);
  await requestCertificate.click();
  const selectCertificate = async sha256 => {
    await selection.selectOption(sha256);
    await page.getByRole("button", { name: "Sélectionner ce certificat public" }).click();
    await page.getByText("Certificat public sélectionné pour la préparation", { exact: true }).waitFor();
  };
  await selectCertificate(first);
  await page.getByText("Installation manuelle avancée", { exact: true }).click();
  const prepare = page.getByRole("button", { name: "Préparer et enregistrer cette configuration" });
  assert.equal(await prepare.isEnabled(), true);
  await selection.selectOption(second);
  assert.equal(await prepare.isDisabled(), true);
  assert.equal(await page.getByText("Certificat public sélectionné pour la préparation").count(), 0);
  await selectCertificate(second);
  assert.equal(await prepare.isEnabled(), true);
  await page.getByLabel("Fichier public existant — mode expert").check();
  assert.equal(await prepare.isDisabled(), true);
  assert.equal(await page.getByLabel("Certificat public serveur DER/CER — chemin sur le serveur").inputValue(), "");
  await page.getByLabel("Fichier public existant — mode expert").uncheck();
  assert.equal(await selection.inputValue(), "");
  assert.equal(await prepare.isDisabled(), true);
  await selectCertificate(first);
  await page.getByLabel("Adresse IP d’écoute VPN").fill("127.0.0.1");
  await page.getByLabel("Port TLS/TCP VPN").fill("443");
  assert.equal(await page.getByLabel("Port de contrôle local — facultatif").isVisible(), false);
  await prepare.click();
  await page.getByText("Configuration préparée. Le service n’est ni installé ni démarré.").waitFor();
  assert.equal(preparation.pipeName, null);
  assert.equal(preparation.controlPort, null);
  assert.equal(preparation.reason, "Action depuis l’assistant de configuration du moteur");
  assert.equal(preparation.authorityId, "auth");
  assert.equal(preparation.policy.document, "policy");
  assert.equal(preparation.policy.trustAnchorSha256, "hash");
  assert.equal("indexedCustody" in preparation, false);
  assert.equal("optionalDirectoryClientCertificate" in preparation, false);
  const directoryCertificate = page.getByLabel("Certificat client sur l’écoute des comptes");
  await directoryCertificate.selectOption("optional");
  await page.getByLabel("Certificat public de l’autorité cliente DER").fill("C:\\fixture\\client-ca.der");
  await page.getByLabel("Liste de révocation cliente DER").fill("C:\\fixture\\client.crl");
  await prepare.click();
  await page.getByText("Configuration préparée. Le service n’est ni installé ni démarré.").waitFor();
  assert.equal(preparation.optionalDirectoryClientCertificate, true);
  assert.deepEqual(preparation.clientPki, { caPath: "C:\\fixture\\client-ca.der", baseCrlPath: "C:\\fixture\\client.crl" });
  await directoryCertificate.selectOption("none");
  await page.getByText("Protection existante et options avancées").click();
  await page.getByText("Protection indépendante au démarrage").click();
  await page.getByLabel("Utiliser le dépositaire configuré et les publications indexées").check();
  const provider = page.getByLabel("Dépositaire existant");
  await provider.locator("option").nth(1).waitFor({ state: "attached" });
  assert.equal(await prepare.isDisabled(), true);
  await provider.selectOption("c".repeat(64));
  await page.getByLabel("Répertoire des publications indexées").fill("C:\\fixture\\publications");
  await page.getByLabel("Certificat public de l’autorité du dépositaire DER").fill("C:\\fixture\\ca.der");
  await page.getByLabel("Liste de révocation du dépositaire DER").fill("C:\\fixture\\ca.crl");
  await page.getByLabel("Certificat public client du dépositaire DER").fill("C:\\fixture\\client.der");
  await prepare.click();
  await page.getByText("Configuration préparée. Le service n’est ni installé ni démarré.").waitFor();
  assert.deepEqual(preparation.indexedCustody, { providerIdentity: "c".repeat(64), publicationDirectory: "C:\\fixture\\publications", serverCaDer: "C:\\fixture\\ca.der", serverCrlDer: "C:\\fixture\\ca.crl", clientCertificateDer: "C:\\fixture\\client.der" });
  await page.getByLabel("Utiliser des fichiers existants — mode expert").check();
  assert.equal(await page.getByLabel("Utiliser le dépositaire configuré et les publications indexées").isChecked(), false);

  await page.getByLabel("Utiliser des fichiers existants — mode expert").uncheck();
  const activate = page.getByRole("button", { name: "Installer et démarrer le moteur VPN" });
  page.once("dialog", dialog => dialog.dismiss());
  await activate.click();
  assert.equal(installation, undefined);
  page.once("dialog", dialog => dialog.accept());
  await activate.click();
  await page.getByRole("alert").filter({ hasText: "L’ouverture des écoutes VPN n’a pas été confirmée" }).waitFor();
  assert.equal(preparation.managedProtection, "existing");
  assert.equal("policy" in preparation || "authorityId" in preparation, false);
  assert.deepEqual(installation, { engineConfigPath: "C:\\fixture\\engine.json", reason: preparation.reason,
    organizationId: "org-test", startImmediately: true, acceptAutomaticRenewalRestart: true });
  assert.equal(await page.getByText(/Moteur VPN prêt/).count(), 0);
  await page.getByRole("alert").filter({ hasText: /programmation du renouvellement reste à vérifier/ }).waitFor();
  assert.equal(await page.getByText("Renouvellement automatique programmé.", { exact: true }).count(), 0);

  engineVerified = true;
  initialization = undefined;
  installation = undefined;
  managedFailure = true;
  await page.reload();
  await selectCertificate(first);
  await page.getByLabel("Adresse IP d’écoute VPN").fill("127.0.0.1");
  await page.getByLabel("Port TLS/TCP VPN").fill("443");
  const renewal = page.getByLabel("Programmer le renouvellement automatique des protections d’accès");
  assert.equal(await renewal.isChecked(), true);
  page.once("dialog", async dialog => {
    assert.match(dialog.message(), /Initialiser la protection/);
    assert.match(dialog.message(), /redémarrer le service VPN/);
    await dialog.accept();
  });
  await activate.click();
  await page.getByRole("alert").filter({ hasText: /Créez d’abord un hub/ }).waitFor();
  assert.equal(installation, undefined);
  assert.equal(preparation.managedProtection, "initial_local");
  assert.equal("policy" in preparation || "authorityId" in preparation, false);
  assert.equal(bootstrapCalls, 1, "The normal workflow sends no separate bootstrap request");
  managedFailure = false;
  page.once("dialog", dialog => dialog.accept());
  await activate.click();
  await page.getByRole("status").filter({ hasText: /Moteur VPN prêt/ }).waitFor();
  await page.getByRole("status").filter({ hasText: /Renouvellement automatique programmé/ }).waitFor();

  installation = undefined;
  await page.reload();
  await selectCertificate(first);
  await page.getByLabel("Adresse IP d’écoute VPN").fill("127.0.0.1");
  await page.getByLabel("Port TLS/TCP VPN").fill("443");
  await renewal.uncheck();
  page.once("dialog", async dialog => {
    assert.doesNotMatch(dialog.message(), /redémarrer le service VPN/);
    await dialog.accept();
  });
  await activate.click();
  await page.getByRole("status").filter({ hasText: /Moteur VPN prêt/ }).waitFor();
  assert.equal("acceptAutomaticRenewalRestart" in installation, false);
  assert.equal(await page.getByText("Renouvellement automatique programmé.", { exact: true }).count(), 0);

  const restartEngine = page.getByRole("button", { name: "Redémarrer le moteur" });
  page.once("dialog", async dialog => {
    assert.match(dialog.message(), /sessions actives seront interrompues/);
    await dialog.dismiss();
  });
  await restartEngine.click();
  assert.equal(restart, undefined);
  page.once("dialog", dialog => dialog.accept());
  await restartEngine.click();
  await page.getByRole("status").filter({ hasText: "Moteur redémarré." }).waitFor();
  assert.deepEqual(restart, { organizationId: "org-test", reason: preparation.reason });

  await page.getByRole("button", { name: "Activer le démarrage automatique", exact: true }).click();
  await page.getByText("Activé pour le prochain démarrage de Windows", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Désactiver le démarrage automatique", exact: true }).click();
  await page.getByRole("button", { name: "Activer le démarrage automatique", exact: true }).waitFor();
  assert.deepEqual(autoStartChanges, [{ organizationId: "org-test", enabled: true }, { organizationId: "org-test", enabled: false }]);

  configurationPreserved = false;
  page.once("dialog", dialog => dialog.accept());
  await restartEngine.click();
  await page.getByRole("alert").filter({ hasText: "La reprise de la configuration et des écoutes reste à vérifier." }).waitFor();
  assert.equal(await page.getByRole("status").filter({ hasText: "Moteur redémarré." }).count(), 0);
  assert.equal(await restartEngine.isDisabled(), true);
});
