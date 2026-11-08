using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Update;

internal static class UpdateResultsTests
{
    internal static async Task RunAsync()
    {
        string root = Path.Combine(Path.GetTempPath(), "kvp-result-" + Guid.NewGuid().ToString("N"));
        string staging = Path.Combine(root, "ApplyLab"); Directory.CreateDirectory(staging);
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var now = DateTimeOffset.UtcNow;
            var order = new Deployment("kermaria-update-deployment-v2", "client-1", Guid.NewGuid().ToString("D"), 7, 4, "0.1.2",
                now.AddMinutes(-10), now.AddMinutes(-5), false, new Package("https://updates.example/package.msi", 1, new string('A', 64), "abc"));
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(order, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            byte[] envelope = JsonSerializer.SerializeToUtf8Bytes(new { payload = Convert.ToBase64String(payload), signature = Convert.ToBase64String(key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) });
            File.WriteAllBytes(Path.Combine(staging, "order.json"), envelope);
            File.WriteAllText(Path.Combine(staging, "package.msi"), "fixture");
            File.WriteAllText(Path.Combine(staging, "handoff.v1.json"), JsonSerializer.Serialize(new HandoffRecord(order.DeploymentId, order.Sequence, order.Version, order.Package.Sha256)));
            var journal = new ApplyJournal(staging, _ => { }, _ => { });
            journal.Write(new ApplyRecord(order.DeploymentId, order.Version, order.Package.Sha256, "health_unverified", 0));
            var replay = new ReplayState(order.Sequence, order.DeploymentId, Convert.ToHexString(SHA256.HashData(envelope)));
            var handler = new ResultHandler(); using var http = new HttpClient(handler);
            bool recovered = false;
            async Task<string> Send(Func<Deployment, InstallationHealth> installed) => await UpdateResults.ReportLockedAsync(staging, replay, "client-1", new Uri("https://updates.example/"), key, http,
                _ => { }, _ => { }, installed, CancellationToken.None, _ => recovered);
            string maintenance = Path.Combine(staging, AgentMaintenanceLease.MarkerName);
            File.WriteAllText(maintenance, "maintenance_pending");
            if (await Send(_ => throw new Exception("Santé interrogée avant restauration SCM")) != "maintenance_pending_manual_review" || handler.Bodies.Count != 0)
                throw new Exception("Résultat envoyé avec maintenance non résolue");
            File.Delete(maintenance);
            bool healthCalled = false;
            var activeUnverified = await UpdateResults.ReportLockedAsync(staging, replay, "client-1", new Uri("https://updates.example/"), key, http,
                _ => { }, _ => { }, _ => { healthCalled = true; return InstallationHealth.Verified; }, CancellationToken.None, _ => false, true);
            if (activeUnverified != "version_observed_health_unverified" || healthCalled || handler.Bodies.Count != 0)
                throw new Exception("Santé active non journalisée acceptée");
            if (await Send(_ => InstallationHealth.VersionUnconfirmed) != "installed_version_unconfirmed" || handler.Bodies.Count != 0)
                throw new Exception("Version non observée signalée installée");
            if (await Send(_ => InstallationHealth.HealthUnverified) != "version_observed_health_unverified" || handler.Bodies.Count != 0 || File.Exists(Path.Combine(staging, "result.v1.json")))
                throw new Exception("Santé absente signalée installée");
            journal.Write(new ApplyRecord(order.DeploymentId, order.Version, order.Package.Sha256, "healthy", 0));
            async Task<string> SendActive() => await UpdateResults.ReportLockedAsync(staging, replay, "client-1", new Uri("https://updates.example/"), key, http,
                _ => { }, _ => { }, _ => InstallationHealth.Verified, CancellationToken.None, _ => false, true);
            if (await SendActive() != "result_unavailable") throw new Exception("503 non conservé");
            if (await SendActive() != "result_acknowledged") throw new Exception("Accusé absent");
            if (handler.Bodies.Count != 2 || handler.Bodies[0] != handler.Bodies[1] || handler.Keys[0] != handler.Keys[1])
                throw new Exception("Rejeu résultat non idempotent");
            Directory.CreateDirectory(Path.Combine(root, "History"));
            string partial = Path.Combine(root, "History", Guid.Parse(order.DeploymentId).ToString("D"));
            Directory.CreateDirectory(partial);
            File.Move(Path.Combine(staging, "order.json"), Path.Combine(partial, "order.json")); // interruption simulée pendant l'archivage
            if (await Send(_ => InstallationHealth.Verified) != "result_archived" || File.Exists(Path.Combine(staging, "handoff.v1.json")))
                throw new Exception("Archivage après accusé incorrect");
            order = order with { DeploymentId = Guid.NewGuid().ToString("D"), Sequence = 8 };
            payload = JsonSerializer.SerializeToUtf8Bytes(order, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            envelope = JsonSerializer.SerializeToUtf8Bytes(new { payload = Convert.ToBase64String(payload), signature = Convert.ToBase64String(key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) });
            replay = new ReplayState(order.Sequence, order.DeploymentId, Convert.ToHexString(SHA256.HashData(envelope)));
            File.WriteAllBytes(Path.Combine(staging, "order.json"), envelope);
            File.WriteAllText(Path.Combine(staging, "package.msi"), "fixture");
            File.WriteAllText(Path.Combine(staging, "handoff.v1.json"), JsonSerializer.Serialize(new HandoffRecord(order.DeploymentId, order.Sequence, order.Version, order.Package.Sha256)));
            journal.Write(new ApplyRecord(order.DeploymentId, order.Version, order.Package.Sha256, "reboot_required", 3010));
            if (await Send(_ => InstallationHealth.Verified) != "handoff_pending_reconciliation" || handler.Bodies.Count != 2)
                throw new Exception("Redémarrage non confirmé signalé comme terminé");
            journal.Write(new ApplyRecord(order.DeploymentId, order.Version, order.Package.Sha256, "installer_failed", 1603));
            if (await Send(_ => throw new Exception("Version interrogée pour un échec")) != "result_acknowledged" || !handler.Bodies[^1].Contains("\"state\":\"failed\""))
                throw new Exception("Échec MSI non signalé");
            if (await Send(_ => InstallationHealth.Verified) != "rollback_unverified_pending" || handler.Bodies.Count != 3)
                throw new Exception("Restauration non vérifiée signalée");
            recovered = true;
            handler.FailNext = true;
            if (await Send(_ => InstallationHealth.Verified) != "result_unavailable") throw new Exception("Coupure de résultat non conservée");
            if (await Send(_ => InstallationHealth.Verified) != "result_acknowledged" || !handler.Bodies[^1].Contains("\"state\":\"rollback_succeeded\"") ||
                handler.Keys[^1] != handler.Keys[^2] || handler.Bodies[^1] != handler.Bodies[^2] || handler.Keys[^1] == handler.Keys[^3])
                throw new Exception("Résultat de restauration absent ou non distinct");
            if (await Send(_ => InstallationHealth.Verified) != "result_archived") throw new Exception("Archive de restauration absente");
        }
        finally { Directory.Delete(root, true); }
    }
    private sealed class ResultHandler : HttpMessageHandler
    {
        internal readonly List<string> Bodies = [], Keys = [];
        internal bool FailNext;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.Method != HttpMethod.Post || request.RequestUri!.AbsolutePath != "/machine/v1/updates/results") throw new Exception("Endpoint résultat incorrect");
            Bodies.Add(await request.Content!.ReadAsStringAsync(token)); Keys.Add(request.Headers.GetValues("Idempotency-Key").Single());
            bool fail = Bodies.Count == 1 || FailNext; FailNext = false;
            return new HttpResponseMessage(fail ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK);
        }
    }
}
