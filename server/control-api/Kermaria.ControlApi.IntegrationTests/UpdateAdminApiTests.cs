using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

public static class UpdateAdminApiTests
{
    public static async Task RunAsync()
    {
        static void Check(bool value, string text) { if (!value) throw new Exception(text); }
        var dir = Path.Combine(Path.GetTempPath(), "kvp-update-api-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        using var catalogKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var admin = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var auditor = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        const string origin = "http://127.0.0.1:5173";
        var now = DateTimeOffset.UtcNow;
        var content = Encoding.UTF8.GetBytes("fixture -- pas un MSI");
        var hash = SHA256.HashData(content);
        var package = new UpdatePackage("0.1.2", 3, Convert.ToHexStringLower(hash), content.Length,
            Convert.ToBase64String(packageKey.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)), false);
        var envelope = UpdateAuthority.Sign(new("org-lab", 1, now.AddHours(2), [package]), catalogKey, now);
        var staticDir = Path.Combine(dir, "web"); Directory.CreateDirectory(staticDir);
        File.WriteAllText(Path.Combine(staticDir, "index.html"), "<html>console fixture</html>");
        Directory.CreateDirectory(Path.Combine(staticDir, "api", "v1", "updates"));
        File.WriteAllText(Path.Combine(staticDir, "api", "v1", "updates", "status"), "fixture à ne jamais servir");
        // Le vérificateur Authenticode est un double pour ce test HTTP ; aucune signature réelle n'est validée ici.
        int approvalChecks = 0;
        using var store = new UpdateStore(dir, catalogKey, packageKey, true, null, null, new string('a', 64), (_, _, _) => approvalChecks++);
        using var journal = new UpdateMachineJournal(dir, catalogKey, true, _ => { }, _ => { });
        var deploymentId = Guid.NewGuid(); var eventId = Guid.NewGuid();
        var journalCatalog = new UpdateCatalog("org-lab", 1, now.AddHours(2), [package]);
        var journalPlan = new UpdateRollout("org-lab", package.Version, ["client-a"], now, 1, 30);
        var signedOrder = UpdateAuthority.CreateDeployment(journalCatalog, journalPlan, "client-a", 0, package.Sequence, deploymentId,
            new Uri("https://updates.example/package.msi"), now, now.AddMinutes(30), catalogKey);
        using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var clientRequest = new CertificateRequest("CN=Update Fixture", clientKey, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder(); san.AddUri(new Uri("urn:kermaria:update:LAB_ONLY:org-lab:client-a"));
        clientRequest.CertificateExtensions.Add(san.Build());
        clientRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
        using var clientCert = clientRequest.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(2));
        var binding = new MachineOrderBinding("org-lab", "client-a", Convert.ToHexStringLower(SHA256.HashData(clientCert.RawData)), deploymentId.ToString("D"), package.Sequence, package.Version);
        using var observedInventory = new MachineInventoryStore(dir, true, _ => { }, _ => { });
        observedInventory.Record("org-lab", "client-a", binding.CertificateSha256, Guid.NewGuid().ToString("D"),
            new MachineInventoryReport("0.1.2", Guid.NewGuid().ToString("B").ToUpperInvariant(), 1), now);
        using (var summary = JsonDocument.Parse(JsonSerializer.Serialize(UpdateStatusObservations.Inventory(observedInventory, "org-lab"))))
            Check(summary.RootElement.GetProperty("status").GetString() == "available" && summary.RootElement.GetProperty("count").GetInt32() == 1, "Inventaire observé absent du diagnostic");
        using (var foreignSummary = JsonDocument.Parse(JsonSerializer.Serialize(UpdateStatusObservations.Inventory(observedInventory, "org-other"))))
            Check(foreignSummary.RootElement.GetProperty("count").GetInt32() == 0, "Inventaire d'une autre organisation exposé");
        journal.RecordIssued(binding, signedOrder, now);
        var result = new UpdateMachineResult(binding.DeploymentId, package.Sequence, eventId.ToString("D"), "failed", package.Version);
        var resultBytes = JsonSerializer.SerializeToUtf8Bytes(result, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        journal.RecordResult("org-lab", "client-a", binding.CertificateSha256, resultBytes, eventId.ToString("D"), now);
        // Enrôlement updater de fixture, sans admission mTLS réelle.
        using (var enrollmentState = new LabState(Path.Combine(dir, "audit.jsonl"), validateUpdateClientCertificate: _ => true))
        {
            var principal = new Principal("lab-admin", "admin", "org-lab"); var enrollmentId = Guid.NewGuid();
            enrollmentState.UpdateEnrollments.Request(principal, Guid.NewGuid(), "reason", "client-a", enrollmentId, clientRequest.CreateSigningRequest(), now);
            enrollmentState.UpdateEnrollments.Approve(principal, Guid.NewGuid(), "reason", enrollmentId, clientCert.RawData, now);
        }
        var app = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", Path.Combine(dir, "audit.jsonl"), 0, WebOrigin: origin), updateStore: store, machineJournal: journal, webRoot: staticDir);
        var disabled = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", Path.Combine(dir, "audit-disabled.jsonl"), 0));
        try
        {
            await app.StartAsync(); await disabled.StartAsync();
            static Uri Address(Microsoft.AspNetCore.Builder.WebApplication app) => new(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single());
            using var http = new HttpClient(new HttpClientHandler { UseCookies = false }) { BaseAddress = Address(app) };
            using var off = new HttpClient { BaseAddress = Address(disabled) };
            off.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", admin);
            using (var unavailable = await off.GetAsync("/api/v1/updates/status")) Check(unavailable.StatusCode == HttpStatusCode.ServiceUnavailable, "Stockage désactivé exposé");
            using (var page = await http.GetAsync("/")) {
                Check(page.StatusCode == HttpStatusCode.OK && (await page.Content.ReadAsStringAsync()).Contains("console fixture") && page.Headers.CacheControl?.NoStore == true, "Console statique locale indisponible");
            }
            using (var anonymous = await http.GetAsync("/api/v1/updates/status")) Check(anonymous.StatusCode == HttpStatusCode.Unauthorized, "Statut anonyme");
            using (var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/updates/results")) {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == HttpStatusCode.OK, "Lecture des résultats refusée");
                using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                var rows = body.RootElement.GetProperty("results");
                Check(body.RootElement.GetProperty("organization").GetString() == "org-lab" && rows.GetArrayLength() == 1 &&
                    rows[0].GetProperty("clientId").GetString() == "client-a" && rows[0].GetProperty("state").GetString() == "failed", "Résultat rapporté incorrect");
            }
            HttpRequestMessage Mutation(string path, string token, Guid key, HttpContent body)
            {
                var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = body };
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                request.Headers.Add("Idempotency-Key", key.ToString("D")); request.Headers.Add("X-Action-Reason", "test local");
                return request;
            }
            var renewalMandate = new UpdateRenewalMandate(Guid.NewGuid(), "org-lab", now.AddDays(1), [new("client-a", binding.CertificateSha256)], []);
            using (var deniedMandate = Mutation("/api/v1/updates/renewal-mandates", auditor, Guid.NewGuid(), JsonContent.Create(renewalMandate)))
            using (var deniedResponse = await http.SendAsync(deniedMandate)) Check(deniedResponse.StatusCode == HttpStatusCode.Forbidden, "Mandat autorisé à l'auditeur");
            var mandateKey = Guid.NewGuid();
            for (int i = 0; i < 2; i++) {
                using var request = Mutation("/api/v1/updates/renewal-mandates", admin, mandateKey, JsonContent.Create(renewalMandate));
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == (i == 0 ? HttpStatusCode.Created : HttpStatusCode.OK), "Approbation ou rejeu du mandat incorrect");
            }
            using (var revoke = Mutation($"/api/v1/updates/renewal-mandates/{renewalMandate.MandateId:D}/revoke", admin, Guid.NewGuid(), JsonContent.Create(new { })))
            using (var response = await http.SendAsync(revoke)) Check(response.StatusCode == HttpStatusCode.OK, "Révocation du mandat refusée");
            using (var absentPolicy = Mutation("/api/v1/updates/rollouts", admin, Guid.NewGuid(), JsonContent.Create(new { catalogRevision = 1, version = package.Version, clients = new[] { "client-a" }, notBefore = now, batchSize = 1, intervalMinutes = 30 })))
            using (var absentResponse = await http.SendAsync(absentPolicy)) Check(absentResponse.StatusCode == HttpStatusCode.ServiceUnavailable, "Plan accepté sans politique machine");
            var policy = new UpdateMachinePolicy("kermaria-update-machine-policy-v1", "org-lab", 1, now.AddMinutes(10), [new("client-a", binding.CertificateSha256)]);
            var policyBytes = JsonSerializer.SerializeToUtf8Bytes(policy, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            var signedPolicy = new SignedUpdateCatalog(Convert.ToBase64String(policyBytes), Convert.ToBase64String(catalogKey.SignData(policyBytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
            using (var deniedPolicy = Mutation("/api/v1/updates/machine-policy", auditor, Guid.NewGuid(), JsonContent.Create(signedPolicy)))
            using (var deniedResponse = await http.SendAsync(deniedPolicy)) Check(deniedResponse.StatusCode == HttpStatusCode.Forbidden, "Auditeur publie une politique machine");
            var policyId = Guid.NewGuid();
            for (int i = 0; i < 2; i++) {
                using var policyRequest = Mutation("/api/v1/updates/machine-policy", admin, policyId, JsonContent.Create(signedPolicy));
                using var policyResponse = await http.SendAsync(policyRequest);
                Check(policyResponse.StatusCode == (i == 0 ? HttpStatusCode.Created : HttpStatusCode.OK), "Politique machine HTTP ou rejeu invalide");
            }
            using (var denied = Mutation("/api/v1/updates/catalogs", auditor, Guid.NewGuid(), JsonContent.Create(envelope)))
            using (var response = await http.SendAsync(denied)) Check(response.StatusCode == HttpStatusCode.Forbidden, "Auditeur publie un catalogue");
            var catalogId = Guid.NewGuid();
            for (int i = 0; i < 2; i++)
            {
                using var request = Mutation("/api/v1/updates/catalogs", admin, catalogId, JsonContent.Create(envelope));
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == (i == 0 ? HttpStatusCode.Created : HttpStatusCode.OK), "Création ou rejeu catalogue HTTP");
            }
            using (var conflict = Mutation("/api/v1/updates/catalogs", admin, catalogId, JsonContent.Create(envelope with { Signature = "AA==" })))
            using (var response = await http.SendAsync(conflict)) Check(response.StatusCode == HttpStatusCode.Conflict, "Conflit HTTP non détecté");
            using (var conflict = Mutation("/api/v1/updates/catalogs", admin, catalogId, JsonContent.Create(envelope)))
            {
                conflict.Headers.Remove("X-Action-Reason"); conflict.Headers.Add("X-Action-Reason", "autre motif");
                using var response = await http.SendAsync(conflict);
                Check(response.StatusCode == HttpStatusCode.Conflict, "Motif différent accepté avec la même clé");
            }
            var packageId = Guid.NewGuid();
            var bytes = new ByteArrayContent(content); bytes.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            using (var upload = Mutation("/api/v1/updates/packages/0.1.2?catalogRevision=1", admin, packageId, bytes))
            using (var response = await http.SendAsync(upload))
            {
                Check(response.StatusCode == HttpStatusCode.Created, "Dépôt HTTP du paquet");
                using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                Check(body.RootElement.GetProperty("status").GetString() == "quarantined", "Paquet non quarantainé");
            }
            using (var noApproval = Mutation("/api/v1/updates/packages/0.1.2/publish", admin, Guid.NewGuid(), JsonContent.Create(new { catalogRevision = 1 })))
            using (var noApprovalResponse = await http.SendAsync(noApproval)) Check(noApprovalResponse.StatusCode == HttpStatusCode.ServiceUnavailable, "Publication sans approbation acceptée");
            using (var denied = Mutation("/api/v1/updates/packages/0.1.2/publish", auditor, Guid.NewGuid(), JsonContent.Create(new { catalogRevision = 1 })))
            using (var response = await http.SendAsync(denied)) Check(response.StatusCode == HttpStatusCode.Forbidden, "Publication auditeur acceptée");
            using (var request = Mutation("/api/v1/updates/packages/0.1.2/approval", auditor, Guid.NewGuid(), JsonContent.Create(new { catalogRevision = 1 })))
            using (var response = await http.SendAsync(request)) Check(response.StatusCode == HttpStatusCode.Forbidden, "Approbation auditeur acceptée");
            var approvalId = Guid.NewGuid();
            for (int i = 0; i < 2; i++)
            {
                using var request = Mutation("/api/v1/updates/packages/0.1.2/approval", admin, approvalId, JsonContent.Create(new { catalogRevision = 1 }));
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == (i == 0 ? HttpStatusCode.Created : HttpStatusCode.OK), "Approbation ou rejeu HTTP invalide");
                using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                Check(body.RootElement.GetProperty("packageStatus").GetString() == "quarantined", "Quarantaine levée à tort");
            }
            Check(approvalChecks == 1, "Vérification du double répétée ou absente");
            var publicationId = Guid.NewGuid();
            for (int i = 0; i < 2; i++)
            {
                using var request = Mutation("/api/v1/updates/packages/0.1.2/publish", admin, publicationId, JsonContent.Create(new { catalogRevision = 1 }));
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == (i == 0 ? HttpStatusCode.Created : HttpStatusCode.OK), "Publication ou rejeu HTTP invalide");
                using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                Check(body.RootElement.GetProperty("delivery").GetString() == "not_asserted" && body.RootElement.GetProperty("packageStatus").GetString() == "publication_recorded", "Délivrance fictive");
            }
            Check(approvalChecks == 3, "Publication non revérifiée");
            using (var conflictPublish = Mutation("/api/v1/updates/packages/0.1.2/publish", admin, publicationId, JsonContent.Create(new { catalogRevision = 1 })))
            {
                conflictPublish.Headers.Remove("X-Action-Reason"); conflictPublish.Headers.Add("X-Action-Reason", "autre motif");
                using var conflictResponse = await http.SendAsync(conflictPublish);
                Check(conflictResponse.StatusCode == HttpStatusCode.Conflict, "Motif de publication différent accepté");
            }
            var replayBytes = new ByteArrayContent(content); replayBytes.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            using (var replay = Mutation("/api/v1/updates/packages/0.1.2?catalogRevision=1", admin, packageId, replayBytes))
            using (var response = await http.SendAsync(replay)) Check(response.StatusCode == HttpStatusCode.OK, "Rejeu paquet HTTP");
            var conflictBytes = new ByteArrayContent(content); conflictBytes.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            using (var conflict = Mutation("/api/v1/updates/packages/0.1.2?catalogRevision=1", admin, packageId, conflictBytes))
            {
                conflict.Headers.Remove("X-Action-Reason"); conflict.Headers.Add("X-Action-Reason", "autre motif");
                using var response = await http.SendAsync(conflict);
                Check(response.StatusCode == HttpStatusCode.Conflict, "Motif paquet différent accepté");
            }
            var automatic = new AutomaticUpdatePolicy(true, 1, package.Version, ["client-a"], now.AddHours(1));
            using (var deniedAutomatic = Mutation("/api/v1/updates/automatic-policy", auditor, Guid.NewGuid(), JsonContent.Create(automatic)))
            using (var deniedResponse = await http.SendAsync(deniedAutomatic)) Check(deniedResponse.StatusCode == HttpStatusCode.Forbidden, "Auditeur autorise l'automatique");
            using (var unknownAutomatic = Mutation("/api/v1/updates/automatic-policy", admin, Guid.NewGuid(), JsonContent.Create(automatic with { Clients = ["client-b"] })))
            using (var refusedResponse = await http.SendAsync(unknownAutomatic)) Check(refusedResponse.StatusCode == HttpStatusCode.Conflict, "Cible automatique non enrôlée acceptée");
            var autoId = Guid.NewGuid();
            for (var i = 0; i < 2; i++) {
                using var request = Mutation("/api/v1/updates/automatic-policy", admin, autoId, JsonContent.Create(automatic));
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == (i == 0 ? HttpStatusCode.Created : HttpStatusCode.OK), "Politique automatique HTTP ou rejeu invalide");
            }
            using (var conflict = Mutation("/api/v1/updates/automatic-policy", admin, autoId, JsonContent.Create(automatic with { ExpiresAt = now.AddMinutes(40) })))
            using (var response = await http.SendAsync(conflict)) Check(response.StatusCode == HttpStatusCode.Conflict, "Conflit de politique automatique non détecté");
            using (var overlap = Mutation("/api/v1/updates/rollouts", admin, Guid.NewGuid(), JsonContent.Create(new { catalogRevision = 1, version = package.Version, clients = new[] { "client-a" }, notBefore = now, batchSize = 1, intervalMinutes = 30 })))
            using (var response = await http.SendAsync(overlap)) Check(response.StatusCode == HttpStatusCode.Conflict, "Plan ciblé chevauchant accepté");
            using (var disable = Mutation("/api/v1/updates/automatic-policy", admin, Guid.NewGuid(), JsonContent.Create(new AutomaticUpdatePolicy(false, 0, "", [], DateTimeOffset.MinValue))))
            using (var response = await http.SendAsync(disable)) Check(response.StatusCode == HttpStatusCode.Created, "Désactivation automatique refusée");
            var plan = new { catalogRevision = 1, version = package.Version, clients = new[] { "client-a" }, notBefore = now.AddMinutes(5), batchSize = 1, intervalMinutes = 30 };
            using (var nonEnrolled = Mutation("/api/v1/updates/rollouts", admin, Guid.NewGuid(), JsonContent.Create(new { catalogRevision = 1, version = package.Version, clients = new[] { "client-b" }, notBefore = now, batchSize = 1, intervalMinutes = 30 })))
            using (var refused = await http.SendAsync(nonEnrolled)) Check(refused.StatusCode == HttpStatusCode.Conflict, "Plan d'une cible non enrôlée accepté");
            using (var login = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin-session/login"))
            {
                login.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin); login.Headers.Add("Origin", origin); login.Headers.Add("X-KVPN-Login", "1");
                using var response = await http.SendAsync(login); Check(response.StatusCode == HttpStatusCode.OK, "Connexion navigateur");
                var cookie = response.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
                using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                var csrf = body.RootElement.GetProperty("csrf").GetString()!;
                using (var deniedApproval = new HttpRequestMessage(HttpMethod.Post, "/api/v1/updates/packages/0.1.2/approval") { Content = JsonContent.Create(new { catalogRevision = 1 }) })
                {
                    deniedApproval.Headers.Add("Cookie", cookie); deniedApproval.Headers.Add("Origin", origin); deniedApproval.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString("D")); deniedApproval.Headers.Add("X-Action-Reason", "test local");
                    using var deniedResponse = await http.SendAsync(deniedApproval);
                    Check(deniedResponse.StatusCode == HttpStatusCode.Forbidden, "Approbation sans CSRF acceptée");
                }
                using (var deniedPublish = new HttpRequestMessage(HttpMethod.Post, "/api/v1/updates/packages/0.1.2/publish") { Content = JsonContent.Create(new { catalogRevision = 1 }) })
                {
                    deniedPublish.Headers.Add("Cookie", cookie); deniedPublish.Headers.Add("Origin", origin); deniedPublish.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString("D")); deniedPublish.Headers.Add("X-Action-Reason", "test local");
                    using var deniedResponse = await http.SendAsync(deniedPublish);
                    Check(deniedResponse.StatusCode == HttpStatusCode.Forbidden, "Publication sans CSRF acceptée");
                }
                var planId = Guid.NewGuid();
                for (int i = 0; i < 2; i++)
                {
                    using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/updates/rollouts") { Content = JsonContent.Create(plan) };
                    request.Headers.Add("Cookie", cookie); request.Headers.Add("Origin", origin); request.Headers.Add("Idempotency-Key", planId.ToString("D")); request.Headers.Add("X-Action-Reason", "test local");
                    if (i == 1) request.Headers.Add("X-KVPN-CSRF", csrf);
                    using var planResponse = await http.SendAsync(request);
                    Check(planResponse.StatusCode == (i == 0 ? HttpStatusCode.Forbidden : HttpStatusCode.Created), "CSRF ou création plan");
                }
            }
            using (var overlap = Mutation("/api/v1/updates/automatic-policy", admin, Guid.NewGuid(), JsonContent.Create(automatic)))
            using (var response = await http.SendAsync(overlap)) Check(response.StatusCode == HttpStatusCode.Conflict, "Politique chevauchant un plan ciblé acceptée");
            using (var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/updates/status"))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
                using var response = await http.SendAsync(request); Check(response.StatusCode == HttpStatusCode.OK, "Lecture auditeur refusée");
                using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                Check(body.RootElement.GetProperty("packages")[0].GetProperty("status").GetString() == "publication_recorded" &&
                    body.RootElement.GetProperty("rollouts")[0].GetProperty("status").GetString() == "planned" &&
                    body.RootElement.GetProperty("rollouts")[0].GetProperty("targetVerification").GetString() == "unavailable" &&
                    body.RootElement.GetProperty("clientResults").GetProperty("status").GetString() == "available" &&
                    body.RootElement.GetProperty("clientResults").GetProperty("count").GetInt32() == 1 &&
                    body.RootElement.GetProperty("inventory").GetProperty("status").GetString() == "unavailable", "Statuts mensongers");
            }
            var groupPolicy = new UpdateGroupPolicy("kermaria-update-groups-v1", "org-lab", 1, now.AddMinutes(10), [new("pilot", ["client-a"])]);
            SignedUpdateCatalog SignGroups(UpdateGroupPolicy value) {
                var payload = JsonSerializer.SerializeToUtf8Bytes(value, new JsonSerializerOptions(JsonSerializerDefaults.Web));
                return new(Convert.ToBase64String(payload), Convert.ToBase64String(catalogKey.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
            }
            var groups = SignGroups(groupPolicy); var groupKey = Guid.NewGuid();
            using (var denied = Mutation("/api/v1/updates/group-policy", auditor, Guid.NewGuid(), JsonContent.Create(groups)))
            using (var response = await http.SendAsync(denied)) Check(response.StatusCode == HttpStatusCode.Forbidden, "Politique groupes par auditeur acceptée");
            using (var foreign = Mutation("/api/v1/updates/group-policy", admin, Guid.NewGuid(), JsonContent.Create(SignGroups(groupPolicy with { Organization = "org-other" }))))
            using (var response = await http.SendAsync(foreign)) Check(response.StatusCode == HttpStatusCode.Conflict, "Politique étrangère acceptée");
            for (int i = 0; i < 2; i++) {
                using var request = Mutation("/api/v1/updates/group-policy", admin, groupKey, JsonContent.Create(groups));
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == (i == 0 ? HttpStatusCode.Created : HttpStatusCode.OK), "Politique groupes ou rejeu HTTP invalide");
            }
            using (var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/updates/groups")) {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == HttpStatusCode.OK && (await response.Content.ReadAsStringAsync()).Contains("pilot"), "Lecture groupes indisponible");
            }
            var groupPlan = new { catalogRevision = 1, version = package.Version, groupId = "pilot", groupRevision = 1, notBefore = now.AddMinutes(5), batchSize = 1, intervalMinutes = 30 };
            var groupPlanId = Guid.NewGuid();
            for (int i = 0; i < 2; i++) {
                using var request = Mutation("/api/v1/updates/group-rollouts", admin, groupPlanId, JsonContent.Create(groupPlan));
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == (i == 0 ? HttpStatusCode.Created : HttpStatusCode.OK), "Plan de groupe ou rejeu HTTP invalide");
            }
            using (var deniedClose = Mutation($"/api/v1/updates/group-rollouts/{groupPlanId:D}/close", auditor, Guid.NewGuid(), JsonContent.Create(new { })))
            using (var response = await http.SendAsync(deniedClose)) Check(response.StatusCode == HttpStatusCode.Forbidden, "Clôture par auditeur acceptée");
            var closeKey = Guid.NewGuid();
            for (int i = 0; i < 2; i++) {
                using var request = Mutation($"/api/v1/updates/group-rollouts/{groupPlanId:D}/close", admin, closeKey, JsonContent.Create(new { }));
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == (i == 0 ? HttpStatusCode.Created : HttpStatusCode.OK), "Clôture ou rejeu HTTP invalide");
            }
            using (var wrong = Mutation($"/api/v1/updates/group-rollouts/{Guid.NewGuid():D}/close", admin, Guid.NewGuid(), JsonContent.Create(new { })))
            using (var response = await http.SendAsync(wrong)) Check(response.StatusCode == HttpStatusCode.Conflict, "Plan absent clôturé");
            using (var statusRequest = new HttpRequestMessage(HttpMethod.Get, "/api/v1/updates/status")) {
                statusRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
                using var response = await http.SendAsync(statusRequest);
                using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                Check(body.RootElement.GetProperty("rollouts").EnumerateArray().Any(e => e.GetProperty("rolloutId").GetGuid() == groupPlanId && e.GetProperty("status").GetString() == "closed"), "Clôture absente du statut");
            }
            using (var denied = Mutation("/api/v1/updates/group-rollouts", auditor, Guid.NewGuid(), JsonContent.Create(groupPlan)))
            using (var response = await http.SendAsync(denied)) Check(response.StatusCode == HttpStatusCode.Forbidden, "Plan de groupe par auditeur accepté");
            using var auditStream = new FileStream(Path.Combine(dir, "audit.jsonl"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var auditReader = new StreamReader(auditStream);
            var audit = await auditReader.ReadToEndAsync();
            Check(audit.Contains("update.catalog.store") && audit.Contains("update.package.store") && audit.Contains("update.package.approval") && audit.Contains("update.package.publish") && audit.Contains("update.rollout.store") && audit.Contains("update.automatic-policy.store") &&
                audit.Contains("admin.session.csrf") && !audit.Contains(admin) && !audit.Contains("test local"), "Audit incomplet ou secret exposé");
        }
        finally
        {
            await app.StopAsync(); await disabled.StopAsync();
            await app.DisposeAsync(); await disabled.DisposeAsync();
            observedInventory.Dispose(); journal.Dispose(); store.Dispose(); Directory.Delete(dir, true);
        }
        Console.WriteLine("UpdateAdmin : HTTP local, RBAC, CSRF, idempotence et quarantaine vérifiés.");
    }
}
