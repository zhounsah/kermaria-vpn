using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Update;

if (args is ["--v213-reboot"])
{
    await RebootTests.RunAsync();
    return;
}

if (args is ["--native-agent-maintenance-lab"])
{
    NativeAgentMaintenanceProbe.Run();
    return;
}

if (args is ["--native-system-maintenance-lab"])
{
    NativeAgentMaintenanceProbe.RunSystem();
    return;
}

if (args is ["--native-recovery-tree-lab"])
{
    if (Environment.GetEnvironmentVariable("KVPN_NATIVE_RECOVERY_PROBE") != "LAB_ONLY" ||
        Environment.MachineName != "KVP-P10-NDISQ1" ||
        WindowsInstallerInventory.Installed().Version != new Version(0, 1, 7))
        throw new InvalidDataException("Sonde de récupération hors clone 0.1.7");
    Console.WriteLine("PASS_NATIVE_RECOVERY_TREE " + RollbackVerification.ProductTreeHash());
    return;
}

if (args is ["--native-helper-acl", var helperDirectory])
{
    ProtectedDirectory.Check(helperDirectory);
    var manifest = Path.Combine(helperDirectory, HelperSnapshot.ManifestName);
    ProtectedDirectory.CheckFile(manifest);
    var id = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(manifest)));
    HelperSnapshot.Verify(helperDirectory, id, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
    HelperSnapshot.Probe(helperDirectory);
    Console.WriteLine("PASS_NATIVE_HELPER_ACL_AND_PROTOCOL");
    return;
}
if (args is ["--native-helper-snapshot", var sourceDirectory, var snapshotRoot])
{
    var snapshot = HelperSnapshot.Materialize(sourceDirectory, snapshotRoot, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
    HelperSnapshot.Probe(snapshot);
    Console.WriteLine("PASS_NATIVE_HELPER_SNAPSHOT " + Path.GetFileName(snapshot));
    return;
}

await ApplyTests.RunAsync();
RollbackVerificationTests.Run();
UpdateCatalogTests.Run();
await UpdateResultsTests.RunAsync();
await UpdateAutomaticTests.RunAsync();
await MachineInventoryReporterTests.RunAsync();
HelperSnapshotTests.Run();
AgentMaintenanceLeaseTests.Run();
ActiveMaintenanceControlTests.Run();
ExpiredPrelaunchRecoveryTests.Run();
await PrelaunchResultTests.RunAsync();
await RepairReconciliationTests.RunAsync();
await ExpiredMaintenanceResumeTests.RunAsync();
await ActivePostInstallTests.RunAsync();
ActiveProductProfileTests.Run();
UpdateHealthTests.Run();
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var now = DateTimeOffset.UtcNow;
var origin = new Uri("https://updates.example/");
var payload = new JsonObject
{
    ["schema"] = "kermaria-update-deployment-v2", ["clientId"] = "client-1",
    ["deploymentId"] = Guid.NewGuid().ToString("D"), ["sequence"] = 7, ["packageSequence"] = 4, ["version"] = "1.2.3",
    ["notBefore"] = now.AddMinutes(-1).ToString("O"), ["expiresAt"] = now.AddMinutes(10).ToString("O"),
    ["revoked"] = false,
    ["package"] = new JsonObject { ["url"] = "https://updates.example/package.msi", ["size"] = 42, ["sha256"] = new string('a', 64), ["signature"] = Convert.ToBase64String(new byte[64]) }
};
byte[] Sign(string body, ECDsa signer)
{
    var bytes = Encoding.UTF8.GetBytes(body);
    return JsonSerializer.SerializeToUtf8Bytes(new { payload = Convert.ToBase64String(bytes), signature = Convert.ToBase64String(signer.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) });
}
byte[] Signed(JsonObject obj) => Sign(obj.ToJsonString(), key);
void Verify(byte[] input, long sequence = 6) => UpdateMetadata.Verify(input, key, "client-1", sequence, now, origin);
void Reject(string label, Action action)
{
    try { action(); throw new Exception("Accepté à tort : " + label); }
    catch (Exception ex) when (ex is InvalidDataException or JsonException or CryptographicException) { }
}
void Mutation(string label, Action<JsonObject> edit)
{
    var copy = (JsonObject)payload.DeepClone(); edit(copy); Reject(label, () => Verify(Signed(copy)));
}
Verify(Signed(payload));
Reject("autre signataire", () => Verify(Sign(payload.ToJsonString(), otherKey)));
Reject("rejeu", () => Verify(Signed(payload), 7));
Reject("JSON dupliqué signé", () => Verify(Sign(payload.ToJsonString().Replace("\"sequence\":7", "\"sequence\":7,\"sequence\":8"), key)));
Reject("enveloppe dupliquée", () => Verify(Encoding.UTF8.GetBytes("{\"payload\":\"AA==\",\"payload\":\"AA==\",\"signature\":\"AA==\"}")));
Mutation("schéma v1", x => { x["schema"] = "kermaria-update-deployment-v1"; x.Remove("packageSequence"); });
Mutation("séquence paquet absente", x => x.Remove("packageSequence"));
Mutation("séquence paquet nulle", x => x["packageSequence"] = 0);
Mutation("séquence paquet négative", x => x["packageSequence"] = -1);
Mutation("séquence paquet supérieure à ordre", x => x["packageSequence"] = 8);
var sameSequence = (JsonObject)payload.DeepClone(); sameSequence["packageSequence"] = 7; Verify(Signed(sameSequence));
var alteredEnvelope = Signed(payload); alteredEnvelope[alteredEnvelope.Length / 2] ^= 1;
Reject("enveloppe altérée", () => Verify(alteredEnvelope));
Mutation("destinataire", x => x["clientId"] = "client-2");
Mutation("révocation", x => x["revoked"] = true);
Mutation("expiration", x => x["expiresAt"] = now.AddSeconds(-1).ToString("O"));
Mutation("planification", x => x["notBefore"] = now.AddMinutes(1).ToString("O"));
Mutation("origine", x => x["package"]!["url"] = "https://evil.example/package.msi");
Mutation("HTTP", x => x["package"]!["url"] = "http://updates.example/package.msi");
Mutation("empreinte", x => x["package"]!["sha256"] = new string('z', 64));
Mutation("taille", x => x["package"]!["size"] = 0);
Mutation("champ inconnu", x => x["command"] = "arbitrary");
Mutation("champ obligatoire", x => x.Remove("revoked"));
using var client = new HttpClient(new FakeHandler(new byte[UpdateMetadata.MaxEnvelopeBytes + 1]));
try { await UpdateTransport.GetEnvelopeAsync(client, new Uri("https://updates.example/poll"), CancellationToken.None); throw new Exception("Réponse excessive acceptée"); }
catch (InvalidDataException) { }
using (var idle = new HttpClient(new StatusHandler(HttpStatusCode.NoContent)))
{
    try { await UpdateTransport.GetEnvelopeAsync(idle, new Uri("https://updates.example/poll"), CancellationToken.None); throw new Exception("Absence d'ordre ignorée"); }
    catch (NoUpdateAvailableException) { }
    try { await UpdateTransport.GetLimitedAsync(idle, new Uri("https://updates.example/machine/v1/updates/catalog"), UpdateCatalog.MaxBytes, CancellationToken.None); throw new Exception("Catalogue absent accepté"); }
    catch (InvalidDataException) { }
}
var content = Encoding.UTF8.GetBytes("paquet de test");
var hash = SHA256.HashData(content);
var descriptor = new Package("https://updates.example/package.msi", content.Length, Convert.ToHexString(hash), Convert.ToBase64String(key.SignHash(hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
await PackageDigest.VerifyAsync(new MemoryStream(content), descriptor, key, CancellationToken.None);
try { await PackageDigest.VerifyAsync(new MemoryStream(content), descriptor, otherKey, CancellationToken.None); throw new Exception("Mauvais signataire accepté"); }
catch (InvalidDataException) { }
foreach (var bad in new[] { content[..^1], content.Concat(new byte[] { 1 }).ToArray(), Enumerable.Repeat((byte)42, content.Length).ToArray() })
{
    try { await PackageDigest.VerifyAsync(new MemoryStream(bad), descriptor, key, CancellationToken.None); throw new Exception("Paquet altéré accepté"); }
    catch (InvalidDataException) { }
}
if (!ProductVersion.TryParse("0.1.0-rc.1", out var rc1) || !ProductVersion.TryParse("0.1.0-rc.2", out var rc2) ||
    !ProductVersion.TryParse("0.1.0", out var release) || rc1.CompareTo(rc2) >= 0 || rc2.CompareTo(release) >= 0)
    throw new Exception("Ordre des versions produit invalide");
foreach (var badVersion in new[] { "0.1", "0.01.0", "0.1.0-rc.0", "0.1.0-rc.01", "0.1.0+build", "0.1.0-beta.1", "0.1.0.1" })
    if (ProductVersion.TryParse(badVersion, out _)) throw new Exception("Version ambiguë acceptée : " + badVersion);

var testDirectory = Path.Combine(Path.GetTempPath(), "kvp-update-test-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(testDirectory);
try
{
    // The injected checks are test doubles. Production uses Windows ACL checks.
    Action<string> checkDir = path => { if (!Directory.Exists(path)) throw new InvalidDataException(); };
    Action<string> checkFile = path => { if (!File.Exists(path)) throw new InvalidDataException(); };
    var configPath = Path.Combine(testDirectory, "update-config.json");
    var encodedKey = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
    var configuration = new JsonObject
    {
        ["schema"] = "kermaria-update-config-v1", ["clientId"] = "client-1", ["origin"] = origin.ToString(),
        ["endpoint"] = "https://updates.example/poll", ["clientCertificateSha256"] = new string('A', 64),
        ["codeSignerCertificateSha256"] = new string('B', 64), ["metadataPublicKey"] = encodedKey, ["packagePublicKey"] = encodedKey, ["pollIntervalSeconds"] = 60
    };
    void WriteConfig(JsonObject value) => File.WriteAllText(configPath, value.ToJsonString());
    WriteConfig(configuration);
    var loaded = UpdateServiceConfiguration.Load(testDirectory, checkDir, checkFile);
    if (loaded.ClientId != "client-1" || loaded.PollIntervalSeconds != 60) throw new Exception("Configuration valide refusée");
    void RejectConfig(string name, Action<JsonObject> mutate)
    {
        var candidate = (JsonObject)configuration.DeepClone(); mutate(candidate); WriteConfig(candidate);
        Reject(name, () => UpdateServiceConfiguration.Load(testDirectory, checkDir, checkFile));
    }
    RejectConfig("origine HTTP", x => x["origin"] = "http://updates.example/");
    RejectConfig("endpoint tiers", x => x["endpoint"] = "https://evil.example/poll");
    RejectConfig("configuration inconnue", x => x["command"] = "install");
    RejectConfig("intervalle nul", x => x["pollIntervalSeconds"] = 0);
    RejectConfig("clé invalide", x => x["metadataPublicKey"] = "AA==");
    RejectConfig("identité cliente absente", x => x.Remove("clientCertificateSha256"));
    RejectConfig("pin signataire absent", x => x.Remove("codeSignerCertificateSha256"));
    RejectConfig("pin signataire invalide", x => x["codeSignerCertificateSha256"] = "invalid");
    File.WriteAllText(configPath, configuration.ToJsonString().Replace("\"clientId\":\"client-1\"", "\"clientId\":\"client-1\",\"clientId\":\"other\""));
    Reject("configuration dupliquée", () => UpdateServiceConfiguration.Load(testDirectory, checkDir, checkFile));
    WriteConfig(configuration);
    Reject("ACL de configuration refusée", () => UpdateServiceConfiguration.Load(testDirectory, checkDir, _ => throw new InvalidDataException()));
    if (OperatingSystem.IsWindows())
    {
        using var certKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var noUsage = new CertificateRequest("CN=kvp-test", certKey, HashAlgorithmName.SHA256);
        using var noUsageCert = noUsage.CreateSelfSigned(now.AddMinutes(-1), now.AddDays(1));
        Reject("certificat sans usage client", () => UpdateWorker.ValidateClientCertificate(noUsageCert));
        var untrusted = new CertificateRequest("CN=kvp-untrusted", certKey, HashAlgorithmName.SHA256);
        var usages = new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") };
        untrusted.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, true));
        using var untrustedCert = untrusted.CreateSelfSigned(now.AddMinutes(-1), now.AddDays(1));
        Reject("certificat client non fiable", () => UpdateWorker.ValidateClientCertificate(untrustedCert));
    }

    using (var stop = new CancellationTokenSource())
    {
        var events = new List<string>(); int attempts = 0;
        await UpdateWorker.RunPollingAsync(_ =>
        {
            attempts++;
            return attempts == 1 ? Task.FromException(new HttpRequestException()) : Task.CompletedTask;
        }, TimeSpan.FromSeconds(60), events.Add, (_, _) => { if (attempts == 2) stop.Cancel(); return Task.CompletedTask; }, stop.Token);
        if (!events.SequenceEqual(new[] { "poll_unavailable", "package_checked_not_installed" })) throw new Exception("États du polling incorrects");
    }
    using (var stop = new CancellationTokenSource())
    {
        var events = new List<string>();
        await UpdateWorker.RunPollingAsync(token => { stop.Cancel(); return Task.FromCanceled(token); }, TimeSpan.FromSeconds(60),
            events.Add, (_, _) => throw new Exception("Attente après arrêt"), stop.Token);
        if (events.Count != 0) throw new Exception("État fictif pendant l'arrêt");
    }
    var binding = ReplayJournal.Binding("client-1", origin, key.ExportSubjectPublicKeyInfo());
    var reservedEnvelope = Signed(payload);
    using (var initial = new ReplayJournal(testDirectory, binding, checkDir, checkFile, true))
    {
        try { using var duplicate = new ReplayJournal(testDirectory, binding, checkDir, checkFile, false); throw new Exception("Verrou concurrent accepté"); }
        catch (IOException) { }
        initial.Reserve(7, payload["deploymentId"]!.GetValue<string>(), reservedEnvelope);
        initial.Reserve(7, payload["deploymentId"]!.GetValue<string>(), reservedEnvelope);
    }
    using (var restarted = new ReplayJournal(testDirectory, binding, checkDir, checkFile, false))
    {
        if (restarted.Read().Sequence != 7) throw new Exception("Séquence perdue au redémarrage");
        Reject("rejeu inférieur", () => restarted.Reserve(6, payload["deploymentId"]!.GetValue<string>(), Signed(payload)));
        Reject("même séquence enveloppe signée différente", () => restarted.Reserve(7, payload["deploymentId"]!.GetValue<string>(), Signed(payload)));
    }
    Reject("liaison différente", () => { using var wrong = new ReplayJournal(testDirectory, new string('F', 64), checkDir, checkFile, false); });
    File.WriteAllText(Path.Combine(testDirectory, "update-replay.v1"), "endommagé");
    Reject("journal corrompu", () => { using var corrupt = new ReplayJournal(testDirectory, binding, checkDir, checkFile, false); });
    File.Delete(Path.Combine(testDirectory, "update-replay.v1"));
    Reject("journal absent", () => { using var missing = new ReplayJournal(testDirectory, binding, checkDir, checkFile, false); });

    using var journal = new ReplayJournal(testDirectory, binding, checkDir, checkFile, true);
    var request = (JsonObject)payload.DeepClone();
    request["package"] = new JsonObject { ["url"] = descriptor.Url, ["size"] = descriptor.Size, ["sha256"] = descriptor.Sha256, ["signature"] = descriptor.Signature };
    request["version"] = "0.1.0-rc.2";
    var envelope = Signed(request);
    int checks = 0;
    using var coordinator = new UpdateCoordinator(new HttpClient(new PollHandler(envelope, content)), journal, testDirectory, "client-1", origin,
        new Uri(origin, "/poll"), key, key, checkDir, checkFile, (_, _) => checks++);
    using (var prepared = await coordinator.PollAsync(CancellationToken.None))
        if (prepared.Deployment.Version != "0.1.0-rc.2" || checks != 1) throw new Exception("Orchestration incomplète");
    using (var resumed = await coordinator.PollAsync(CancellationToken.None)) { }
    if (checks != 2 || Directory.GetFiles(testDirectory, ".update-package-*").Length != 0) throw new Exception("Reprise ou suppression invalide");
    using (var truncated = new UpdateCoordinator(new HttpClient(new PollHandler(envelope, content[..^1])), journal, testDirectory, "client-1", origin,
        new Uri(origin, "/poll"), key, key, checkDir, checkFile, (_, _) => throw new Exception("Authenticode appelé sur paquet tronqué")))
    {
        try { using var unexpected = await truncated.PollAsync(CancellationToken.None); throw new Exception("Paquet tronqué accepté"); }
        catch (InvalidDataException) { }
    }
    using (var rejected = new UpdateCoordinator(new HttpClient(new PollHandler(envelope, content)), journal, testDirectory, "client-1", origin,
        new Uri(origin, "/poll"), key, key, checkDir, checkFile, (_, _) => throw new InvalidDataException("Signature refusée")))
    {
        try { using var unexpected = await rejected.PollAsync(CancellationToken.None); throw new Exception("Signature rejetée acceptée"); }
        catch (InvalidDataException) { }
    }
    var interruptedHandler = new InterruptedHandler(envelope, content);
    using (var interrupted = new UpdateCoordinator(new HttpClient(interruptedHandler), journal, testDirectory, "client-1", origin,
        new Uri(origin, "/poll"), key, key, checkDir, checkFile, (_, _) => throw new Exception("Authenticode appelé après coupure")))
    {
        try { using var unexpected = await interrupted.PollAsync(CancellationToken.None); throw new Exception("Coupure acceptée"); }
        catch (IOException) { }
    }
    if (interruptedHandler.Downloads != 2 || journal.Read().Sequence != 7 || Directory.GetFiles(testDirectory, ".update-package-*").Length != 0)
        throw new Exception("Reprise après échec invalide");
    var recoveredHandler = new RecoveringDownloadHandler(envelope, content);
    using (var recovered = new UpdateCoordinator(new HttpClient(recoveredHandler), journal, testDirectory, "client-1", origin,
        new Uri(origin, "/poll"), key, key, checkDir, checkFile, (_, _) => { }))
    using (var prepared = await recovered.PollAsync(CancellationToken.None))
        if (recoveredHandler.Downloads != 2 || prepared.Deployment.Sequence != 7)
            throw new Exception("Reprise de téléchargement incomplète");
    if (Directory.GetFiles(testDirectory, ".update-package-*").Length != 0)
        throw new Exception("Fichier de téléchargement conservé");
    var shortHandler = new ShortThenCompleteHandler(envelope, content);
    using (var recovered = new UpdateCoordinator(new HttpClient(shortHandler), journal, testDirectory, "client-1", origin,
        new Uri(origin, "/poll"), key, key, checkDir, checkFile, (_, _) => { }))
    using (var prepared = await recovered.PollAsync(CancellationToken.None))
        if (shortHandler.Downloads != 2 || prepared.Deployment.Sequence != 7)
            throw new Exception("Flux court sans taille déclaré complet");
    using (var resumed = await coordinator.PollAsync(CancellationToken.None)) { }
    var pipeline = new PipelineConfiguration("kermaria-update-pipeline-v1", "LAB_ONLY", "org-lab", encodedKey);
    pipeline.Validate();
    if (pipeline.ManagedMaintenance) throw new Exception("Maintenance activée sans consentement local explicite");
    var managedPipeline = pipeline with { Schema = "kermaria-update-pipeline-v2", ManageAgentService = true };
    managedPipeline.Validate();
    if (!managedPipeline.ManagedMaintenance) throw new Exception("Maintenance explicite ignorée");
    Reject("option de maintenance ajoutée au schéma v1", () => (pipeline with { ManageAgentService = true }).Validate());
    Reject("schéma v2 sans maintenance explicite", () => (managedPipeline with { ManageAgentService = null }).Validate());
    Reject("schéma v2 désactivé", () => (managedPipeline with { ManageAgentService = false }).Validate());
    File.WriteAllText(Path.Combine(testDirectory, "update-catalog.v1"), "KVP-CATALOG-1\n" + pipeline.Binding() + "\n0\n\n");
    var catalogPayload = new JsonObject { ["organization"] = "org-lab", ["revision"] = 1, ["expiresAt"] = now.AddHours(1).ToString("O"),
        ["packages"] = new JsonArray(new JsonObject { ["version"] = "0.1.0-rc.2", ["sequence"] = 4, ["size"] = descriptor.Size,
            ["sha256"] = descriptor.Sha256.ToLowerInvariant(), ["signature"] = descriptor.Signature, ["revoked"] = false }) };
    var catalogEnvelope = Sign(catalogPayload.ToJsonString(), key);
    var catalogHandler = new CatalogPollHandler(catalogEnvelope, envelope, content);
    using (var withCatalog = new UpdateCoordinator(new HttpClient(catalogHandler), journal, testDirectory, "client-1", origin,
        new Uri(origin, "/poll"), key, key, checkDir, checkFile, (_, _) => { }))
    {
        withCatalog.RequireCatalog(pipeline, key);
        using var validated = await withCatalog.PollAsync(CancellationToken.None);
        if (catalogHandler.Downloads != 1) throw new Exception("Paquet autorisé non téléchargé");
    }
    var retryRequest = (JsonObject)request.DeepClone(); retryRequest["sequence"] = 8;
    var retryEnvelope = Signed(retryRequest);
    var retryHandler = new CatalogPollHandler(catalogEnvelope, retryEnvelope, content);
    using (var retry = new UpdateCoordinator(new HttpClient(retryHandler), journal, testDirectory, "client-1", origin,
        new Uri(origin, "/poll"), key, key, checkDir, checkFile, (_, _) => { }))
    {
        retry.RequireCatalog(pipeline, key);
        using var validated = await retry.PollAsync(CancellationToken.None);
        if (validated.Deployment.Sequence != 8 || validated.Deployment.PackageSequence != 4 || retryHandler.Downloads != 1 || journal.Read().Sequence != 8)
            throw new Exception("Nouvelle tentative du même paquet refusée");
    }
    var idleHandler = new CatalogIdleHandler(catalogEnvelope);
    using (var idleCoordinator = new UpdateCoordinator(new HttpClient(idleHandler), journal, testDirectory, "client-1", origin,
        new Uri(origin, "/poll"), key, key, checkDir, checkFile, (_, _) => throw new Exception("Authenticode sans ordre")))
    {
        idleCoordinator.RequireCatalog(pipeline, key);
        try { using var ignored = await idleCoordinator.PollAsync(CancellationToken.None); throw new Exception("204 traité comme ordre"); }
        catch (NoUpdateAvailableException) { }
        if (idleHandler.Downloads != 0 || journal.Read().Sequence != 8 || Directory.GetFiles(testDirectory, ".update-package-*").Length != 0)
            throw new Exception("204 a modifié l'ordre ou téléchargé un paquet");
    }
    catalogPayload["revision"] = 2; catalogPayload["packages"]![0]!["revoked"] = true;
    retryRequest["sequence"] = 9;
    var revokedHandler = new CatalogPollHandler(Sign(catalogPayload.ToJsonString(), key), Signed(retryRequest), content);
    using (var rejectedCatalog = new UpdateCoordinator(new HttpClient(revokedHandler), journal, testDirectory, "client-1", origin,
        new Uri(origin, "/poll"), key, key, checkDir, checkFile, (_, _) => { }))
    {
        rejectedCatalog.RequireCatalog(pipeline, key);
        try { using var ignored = await rejectedCatalog.PollAsync(CancellationToken.None); throw new Exception("Révocation catalogue ignorée"); }
        catch (InvalidDataException) { }
        if (revokedHandler.Downloads != 0) throw new Exception("Paquet révoqué téléchargé");
    }
    if (OperatingSystem.IsWindows())
    {
        string unsignedPath = Path.Combine(testDirectory, "unsigned.msi");
        using var unsigned = new FileStream(unsignedPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read);
        unsigned.Write(content); unsigned.Flush(true);
        Reject("Authenticode absent", () => Authenticode.Verify(unsignedPath, unsigned, new string('B', 64)));
    }
}
finally { Directory.Delete(testDirectory, true); }
Console.WriteLine("Vérifications locales des métadonnées et limite HTTP : OK");

sealed class FakeHandler(byte[] bytes) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) });
}

sealed class StatusHandler(HttpStatusCode status) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(new HttpResponseMessage(status));
}

sealed class CatalogPollHandler(byte[] catalog, byte[] envelope, byte[] package) : HttpMessageHandler
{
    public int Downloads;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        string path = request.RequestUri!.AbsolutePath;
        if (path == "/package.msi") Downloads++;
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(path == "/machine/v1/updates/catalog" ? catalog : path == "/poll" ? envelope : package) });
    }
}

sealed class CatalogIdleHandler(byte[] catalog) : HttpMessageHandler
{
    public int Downloads;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var path = request.RequestUri!.AbsolutePath;
        if (path == "/machine/v1/updates/catalog") return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(catalog) });
        if (path == "/poll") return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
        Downloads++;
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError));
    }
}

sealed class PollHandler(byte[] envelope, byte[] package) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(request.RequestUri!.AbsolutePath == "/poll" ? envelope : package) });
}

sealed class InterruptedHandler(byte[] envelope, byte[] package) : HttpMessageHandler
{
    public int Downloads;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var content = request.RequestUri!.AbsolutePath == "/poll"
            ? (HttpContent)new ByteArrayContent(envelope) : new InterruptedContent(package);
        if (request.RequestUri.AbsolutePath != "/poll") Downloads++;
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
    }
}
sealed class RecoveringDownloadHandler(byte[] envelope, byte[] package) : HttpMessageHandler
{
    public int Downloads;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.RequestUri!.AbsolutePath == "/poll")
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(envelope) });
        Downloads++;
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        { Content = Downloads == 1 ? new InterruptedContent(package) : new ByteArrayContent(package) });
    }
}
sealed class ShortThenCompleteHandler(byte[] envelope, byte[] package) : HttpMessageHandler
{
    public int Downloads;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.RequestUri!.AbsolutePath == "/poll")
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(envelope) });
        Downloads++;
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        { Content = Downloads == 1 ? new NoLengthContent(package[..^1]) : new ByteArrayContent(package) });
    }
}
sealed class NoLengthContent(byte[] content) : HttpContent
{
    protected override bool TryComputeLength(out long length) { length = 0; return false; }
    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => throw new NotSupportedException();
    protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new MemoryStream(content));
}
sealed class InterruptedContent(byte[] content) : HttpContent
{
    protected override bool TryComputeLength(out long length) { length = 0; return false; }
    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => throw new NotSupportedException();
    protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new InterruptedStream(content));
}
sealed class InterruptedStream(byte[] content) : MemoryStream(content)
{
    private bool first = true;
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (!first) throw new IOException("Coupure simulée");
        first = false;
        return base.ReadAsync(buffer[..Math.Min(3, buffer.Length)], cancellationToken);
    }
}
