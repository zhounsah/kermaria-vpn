using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

// Les statuts 201/200/409 suivent les mutations administratives existantes.
public static class V213OrderCloseTests
{
    public static async Task RunAsync()
    {
        var dir = Path.Combine(Path.GetTempPath(), "kvp-v213-close-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        using var orderKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var packageKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var admin = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var auditor = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var issuedAt = DateTimeOffset.UtcNow;
        var clock = new Clock { Now = issuedAt };
        var id = Guid.NewGuid(); var key = Guid.NewGuid();
        const string client = "client-a";
        var evidence = new string('a', 64);
        var binding = new MachineOrderBinding("org-lab", client, new string('b', 64), id.ToString("D"), 7, "0.1.2");
        var package = new UpdatePackage(binding.Version, 2, new string('c', 64), 12, Convert.ToBase64String(new byte[64]), false);
        var catalog = new UpdateCatalog(binding.Organization, 1, issuedAt.AddHours(2), [package]);
        var plan = new UpdateRollout(binding.Organization, binding.Version, [client], issuedAt.AddMinutes(-1), 1, 1);
        SignedUpdateCatalog Sign(MachineOrderBinding b) => UpdateAuthority.CreateDeployment(catalog, plan, client, 0,
            b.Sequence, Guid.Parse(b.DeploymentId), new Uri("https://updates.example/package.msi"), issuedAt, issuedAt.AddMinutes(10), orderKey);
        var failures = new List<string>();
        void Check(bool condition, string message) { if (!condition) failures.Add(message); }
        Action<string> checkDir = p => { if (!Directory.Exists(p)) throw new InvalidDataException(); };
        Action<string> checkFile = p => { if (!File.Exists(p)) throw new InvalidDataException(); };
        UpdateStore? store = null; UpdateMachineJournal? journal = null; WebApplication? app = null; HttpClient? http = null;
        async Task Start(bool initialize)
        {
            store = new UpdateStore(dir, orderKey, packageKey, initialize, checkDir, checkFile, new string('d', 64), (_, _, _) => { });
            journal = new UpdateMachineJournal(dir, orderKey, initialize, checkDir, checkFile);
            if (initialize) journal.RecordIssued(binding, Sign(binding), issuedAt);
            app = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", Path.Combine(dir, "audit.jsonl"), 0), clock, store, journal);
            await app.StartAsync();
            http = new HttpClient { BaseAddress = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()) };
        }
        async Task Stop()
        {
            http?.Dispose();
            if (app is not null) { await app.StopAsync(); await app.DisposeAsync(); }
            journal?.Dispose(); store?.Dispose();
            http = null; app = null; journal = null; store = null;
        }
        async Task<HttpStatusCode> Post(string deployment, object body, string? token, string? idempotency, string? reason = "recuperation verifiee")
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/updates/orders/{deployment}/close") { Content = JsonContent.Create(body) };
            if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (idempotency is not null) request.Headers.TryAddWithoutValidation("Idempotency-Key", idempotency);
            if (reason is not null) request.Headers.TryAddWithoutValidation("X-Action-Reason", reason);
            using var response = await http!.SendAsync(request);
            return response.StatusCode;
        }
        object Body(string c, string hash) => new { clientId = c, recoveryEvidenceSha256 = hash };
        string NewKey() => Guid.NewGuid().ToString("D");
        async Task Expect(string label, HttpStatusCode expected, string deployment, object body, string? token, string? requestKey, string? reason = "recuperation verifiee")
        {
            var actual = await Post(deployment, body, token, requestKey, reason);
            Check(actual == expected, $"{label} : HTTP {(int)actual}, attendu {(int)expected}");
        }
        try
        {
            await Start(true);
            var path = id.ToString("D"); var body = Body(client, evidence);
            await Expect("anonyme", HttpStatusCode.Unauthorized, path, body, null, NewKey());
            await Expect("auditeur", HttpStatusCode.Forbidden, path, body, auditor, NewKey());
            await Expect("clé absente", HttpStatusCode.BadRequest, path, body, admin, null);
            await Expect("motif absent", HttpStatusCode.BadRequest, path, body, admin, NewKey(), null);
            await Expect("UUID invalide", HttpStatusCode.BadRequest, "incorrect", body, admin, NewKey());
            await Expect("empreinte invalide", HttpStatusCode.BadRequest, path, Body(client, "invalid"), admin, NewKey());
            await Expect("ordre inconnu", HttpStatusCode.Conflict, Guid.NewGuid().ToString("D"), body, admin, NewKey());
            await Expect("autre client", HttpStatusCode.Conflict, path, Body("client-b", evidence), admin, NewKey());
            await Expect("ordre non expiré", HttpStatusCode.Conflict, path, body, admin, NewKey());
            try { journal!.Close(new Principal("admin", "admin", "org-other"), Guid.NewGuid(), id, client, evidence.ToUpperInvariant(), new string('F', 64), issuedAt.AddMinutes(11)); failures.Add("Clôture par une autre organisation acceptée."); }
            catch (InvalidDataException) { }
            Check(journal!.Read("org-lab").Length == 1, "Une requête refusée a modifié le journal machine.");
            using (var before = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(dir, "machine-orders.v1.json"))))
                Check(!before.RootElement.GetProperty("events")[0].TryGetProperty("closure", out _), "L'ordre sans clôture ne doit pas ajouter de champ inconnu aux anciens binaires.");

            clock.Now = issuedAt.AddMinutes(11);
            await Expect("clôture expirée", HttpStatusCode.Created, path, body, admin, key.ToString("D"));
            await Expect("rejeu identique", HttpStatusCode.OK, path, body, admin, key.ToString("D"));
            await Expect("rejeu avec autre empreinte", HttpStatusCode.Conflict, path, Body(client, new string('e', 64)), admin, key.ToString("D"));
            await Expect("rejeu avec autre motif", HttpStatusCode.Conflict, path, body, admin, key.ToString("D"), "autre motif");
            await Expect("clôture avec autre clé", HttpStatusCode.Conflict, path, body, admin, NewKey());
            Check(journal.Read("org-lab").Count(e => e.Kind == "result") == 0, "La clôture ne doit pas fabriquer un résultat machine.");
            Check(journal.Read("org-lab").Count(e => e.Kind == "closed") == 1, "Une clôture durable unique est attendue.");
            using (var after = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(dir, "machine-orders.v1.json"))))
            {
                var entries = after.RootElement.GetProperty("events");
                Check(!entries[0].TryGetProperty("closure", out _) && entries[1].TryGetProperty("closure", out _), "Champ closure présent hors événement closed ou absent de closed.");
            }
            await Stop();

            await Start(false);
            await Expect("rejeu après redémarrage", HttpStatusCode.OK, path, body, admin, key.ToString("D"));
            Check(journal!.Read("org-lab").Count(e => e.Kind == "closed") == 1, "Clôture perdue ou dupliquée après redémarrage.");
            var next = binding with { DeploymentId = Guid.NewGuid().ToString("D"), Sequence = binding.Sequence + 1, Version = "0.1.3" };
            var nextCatalog = catalog with { Packages = [package with { Version = next.Version, Sequence = 3 }] };
            var nextPlan = plan with { Version = next.Version };
            SignedUpdateCatalog SignNext(MachineOrderBinding b) => UpdateAuthority.CreateDeployment(nextCatalog, nextPlan, client, 0,
                b.Sequence, Guid.Parse(b.DeploymentId), new Uri("https://updates.example/package.msi"), issuedAt, issuedAt.AddMinutes(10), orderKey);
            try { Check(journal.RecordIssued(next, SignNext(next), issuedAt), "La version supérieure et la séquence suivante doivent rester utilisables."); }
            catch (Exception e) { failures.Add("Séquence suivante refusée : " + e.GetType().Name); }
            var reused = next with { DeploymentId = Guid.NewGuid().ToString("D"), Sequence = binding.Sequence };
            try { journal.RecordIssued(reused, SignNext(reused), issuedAt); failures.Add("Ancienne séquence acceptée après clôture."); }
            catch (InvalidDataException) { }
            var resultId = Guid.NewGuid().ToString("D");
            var result = JsonSerializer.SerializeToUtf8Bytes(new { deploymentId = next.DeploymentId, sequence = next.Sequence, eventId = resultId, state = "failed", version = next.Version });
            Check(journal.RecordResult(next.Organization, next.ClientId, next.CertificateSha256, result, resultId, clock.Now), "Résultat de la tentative suivante absent.");
            await Expect("ordre avec résultat", HttpStatusCode.Conflict, next.DeploymentId, body, admin, NewKey());
            Check(journal.Read("org-lab").Count(e => e.Kind == "result") == 1, "Résultat existant modifié par la clôture.");
            using (var state = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(dir, "machine-orders.v1.json"))))
                Check(state.RootElement.GetProperty("events").EnumerateArray().Where(e => e.GetProperty("kind").GetString() != "closed").All(e => !e.TryGetProperty("closure", out _)),
                    "Le champ closure ne doit figurer ni sur issued ni sur result.");
            Check(journal.Read("org-other").Length == 0, "Journal d'une autre organisation exposé.");
            var lateId = Guid.NewGuid().ToString("D");
            var late = JsonSerializer.SerializeToUtf8Bytes(new { deploymentId = binding.DeploymentId, sequence = binding.Sequence, eventId = lateId, state = "installed", version = binding.Version });
            try { journal.RecordResult(binding.Organization, client, binding.CertificateSha256, late, lateId, clock.Now); failures.Add("Résultat tardif accepté après clôture manuelle."); }
            catch (Exception e) when (e is InvalidDataException or MachineResultConflictException) { }
            try { Check(journal.Read("org-lab").Count(e => e.Kind == "closed") == 1, "Clôture perdue après résultat tardif."); }
            catch (InvalidDataException) { failures.Add("Journal indisponible après refus du résultat tardif."); }
            await Stop();
            try { await Start(false); }
            catch (Exception e) when (e is InvalidDataException or IOException) { failures.Add("Journal illisible au redémarrage après résultat tardif : " + e.Message); }
        }
        finally { await Stop(); Directory.Delete(dir, true); }
        foreach (var failure in failures) Console.Error.WriteLine("V213 ECHEC : " + failure);
        if (failures.Count != 0) throw new InvalidOperationException($"V213 clôture : {failures.Count} vérification(s) échouée(s).");
        V213OrderCloseDeliveryTests.Run();
        Console.WriteLine("V213 clôture : contrat HTTP et persistance vérifiés sur fixtures locales.");
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; }
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
