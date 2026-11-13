using Kermaria.Update;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

internal static class RebootTests
{
    internal static async Task RunAsync()
    {
        var previous = Guid.NewGuid(); var next = Guid.NewGuid();
        var bootUtc = new DateTime(2026, 11, 8, 20, 0, 0, DateTimeKind.Utc);
        var bootEvent = RebootEvidence.BootEventIdentity(10, bootUtc, "fixture");
        if (bootEvent != RebootEvidence.BootEventIdentity(10, bootUtc, "FIXTURE") ||
            bootEvent == RebootEvidence.BootEventIdentity(11, bootUtc, "fixture") ||
            bootEvent == RebootEvidence.BootEventIdentity(10, bootUtc.AddSeconds(1), "fixture"))
            throw new Exception("Événement de démarrage non lié au témoin");
        try { RebootEvidence.BootEventIdentity(0, bootUtc, "fixture"); throw new Exception("Événement absent accepté"); }
        catch (InvalidDataException) { }
        if (!RebootReconciliation.ExecutableVersionMatches(new Version(0, 2, 6), 1, 0, 2, 6) ||
            RebootReconciliation.ExecutableVersionMatches(new Version(0, 2, 6), 1, 0, 2, 5)) throw new Exception("Version exécutable non liée au MSI");
        var request = new ApplyRecord(Guid.NewGuid().ToString("D"), "1.2.3", new string('A', 64), "prepared", null);
        foreach (var code in new[] { 3010, 1641 })
        {
            var journal = new Journal(); var installer = new Installer(code); bool captured = false;
            var result = await ApplyTransaction.ExecuteAsync(request, Path.GetFullPath("fixture.msi"), journal, new Evidence(), installer, CancellationToken.None,
                record => { if (journal.Value != record || record.Phase != "launching" || installer.Calls != 0) throw new Exception("Ordre du témoin invalide"); captured = true; });
            if (!captured || result.Phase != "reboot_required" || result.ExitCode != code || journal.Value != result) throw new Exception("Résultat reboot perdu");
            if (RebootEvidence.Classify(result, previous, previous) != "reboot_required_same_boot" ||
                RebootEvidence.Classify(result, previous, next) != "reboot_observed_verification_required" ||
                RebootEvidence.Classify(result, Guid.Empty, next) != "boot_identity_unavailable") throw new Exception("Classification de boot invalide");
        }
        var ambiguous = request with { Phase = "launching" };
        var suspendedJournal = new Journal();
        var suspended = await ApplyTransaction.ExecuteAsync(request, Path.GetFullPath("fixture.msi"), suspendedJournal, new Evidence(), new Installer(1604), CancellationToken.None);
        if (suspended.Phase != "installer_returned" || suspended.ExitCode != 1604) throw new Exception("Installation suspendue traitée comme terminée");
        if (RebootEvidence.Classify(ambiguous, previous, next) != "launching_ambiguous_manual_review") throw new Exception("Lancement ambigu accepté");
        if (RebootControl.Requestable(ambiguous) || RebootControl.Requestable(request with { Phase = "reboot_required", ExitCode = 1641 }) ||
            !RebootControl.Requestable(request with { Phase = "reboot_required", ExitCode = 3010 })) throw new Exception("Autorisation reboot invalide");
        var shutdown = RebootControl.CreateShutdownStartInfo();
        if (shutdown.UseShellExecute || shutdown.ArgumentList.Contains("/f") || !shutdown.ArgumentList.Contains("/r") ||
            shutdown.ArgumentList[shutdown.ArgumentList.IndexOf("/t") + 1] != "0") throw new Exception("Commande de reboot forcé");
        var blocked = new Journal(); var never = new Installer(0);
        try
        {
            await ApplyTransaction.ExecuteAsync(request, Path.GetFullPath("fixture.msi"), blocked, new Evidence(), never, CancellationToken.None,
                _ => throw new InvalidDataException("Témoin indisponible"));
            throw new Exception("Échec du témoin ignoré");
        }
        catch (InvalidDataException) { }
        if (blocked.Value?.Phase != "launching" || never.Calls != 0) throw new Exception("Lancement malgré absence de témoin");
        if (OperatingSystem.IsWindows() && (RebootEvidence.CurrentBootId() == Guid.Empty || RebootEvidence.CurrentBootId() != RebootEvidence.CurrentBootId()))
            throw new Exception("Identité de boot native incohérente");
        TestQualification();
        await TestReporting();
        Console.WriteLine("PASS_V213_REBOOT_LOCAL (MSI et santé simulés ; identité de boot native si Windows)");
    }
    private static void TestQualification()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrong = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow; var vm = Guid.NewGuid();
        var order = new Deployment("kermaria-update-deployment-v2", "c1", Guid.NewGuid().ToString("D"), 10, 5, "0.2.6", now.AddMinutes(-1), now.AddMinutes(20), false,
            new Package("https://updates.example/p.msi", 1, new string('A', 64), "fixture"));
        var config = new RebootQualificationConfig("kermaria-reboot-qualification-config-v1", "LAB_ONLY", vm.ToString("D"));
        var policy = new RebootQualificationPolicy("kermaria-reboot-qualification-v1", "LAB_ONLY", order.ClientId, order.DeploymentId, order.Sequence,
            order.Package.Sha256, vm.ToString("D"), "1641", now.AddMinutes(-1), now.AddMinutes(5));
        byte[] Sign(RebootQualificationPolicy p, ECDsa signer)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(p, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            return JsonSerializer.SerializeToUtf8Bytes(new { payload = Convert.ToBase64String(bytes), signature = Convert.ToBase64String(signer.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) });
        }
        byte[] signed = Sign(policy, key);
        _ = RebootQualification.Verify(signed, key, order, config, vm, now);
        void Reject(byte[] envelope, Deployment target, RebootQualificationConfig setting, Guid actual, DateTimeOffset time)
        {
            try { RebootQualification.Verify(envelope, key, target, setting, actual, time); throw new Exception("Qualification invalide acceptée"); }
            catch (InvalidDataException) { }
        }
        Reject(Sign(policy, wrong), order, config, vm, now);
        Reject(signed, order, config, Guid.NewGuid(), now);
        Reject(signed, order, config with { Scope = "PRODUCTION" }, vm, now);
        Reject(signed, order with { DeploymentId = Guid.NewGuid().ToString("D") }, config, vm, now);
        Reject(signed, order with { Sequence = 11 }, config, vm, now);
        Reject(signed, order with { Package = order.Package with { Sha256 = new string('B', 64) } }, config, vm, now);
        Reject(signed, order, config, vm, now.AddMinutes(6));
        Reject(Sign(policy with { ExpiresAt = now.AddHours(3) }, key), order, config, vm, now);
        Reject(Sign(policy with { Scenario = "3010" }, key), order, config, vm, now);
        if (OperatingSystem.IsWindows())
        {
            string path = Path.Combine(Path.GetTempPath(), "fixture.msi");
            if (!WindowsMsiInstaller.CreateStartInfo(path).ArgumentList.Contains("/norestart") ||
                WindowsMsiInstaller.CreateStartInfo(path, null, true).ArgumentList.Contains("/norestart"))
                throw new Exception("Politique de redémarrage MSI incorrecte");
        }
    }
    private static async Task TestReporting()
    {
        string root = Path.Combine(Path.GetTempPath(), "kvp-v213-" + Guid.NewGuid().ToString("N"));
        string staging = Path.Combine(root, "ApplyLab"); Directory.CreateDirectory(staging);
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var now = DateTimeOffset.UtcNow;
            var order = new Deployment("kermaria-update-deployment-v2", "client-1", Guid.NewGuid().ToString("D"), 7, 4, "0.1.2",
                now.AddMinutes(-10), now.AddMinutes(-5), false, new Package("https://updates.example/package.msi", 1, new string('A', 64), "fixture"));
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(order, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            byte[] envelope = JsonSerializer.SerializeToUtf8Bytes(new { payload = Convert.ToBase64String(payload), signature = Convert.ToBase64String(key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) });
            File.WriteAllBytes(Path.Combine(staging, "order.json"), envelope);
            File.WriteAllText(Path.Combine(staging, "handoff.v1.json"), JsonSerializer.Serialize(new HandoffRecord(order.DeploymentId, order.Sequence, order.Version, order.Package.Sha256)));
            var replay = new ReplayState(order.Sequence, order.DeploymentId, Convert.ToHexString(SHA256.HashData(envelope)));
            var journal = new ApplyJournal(staging, _ => { }, _ => { });
            using var handler = new Handler(); using var http = new HttpClient(handler);
            string outcome = "reboot_required_same_boot"; int checks = 0; bool healthy = true;
            Task<string> Send() => UpdateResults.ReportLockedAsync(staging, replay, "client-1", new Uri("https://updates.example/"), key, http,
                _ => { }, _ => { }, _ => healthy ? InstallationHealth.Verified : InstallationHealth.HealthUnverified, CancellationToken.None,
                _ => false, true, null, (state, signed) => { checks++; if (state.DeploymentId != signed.DeploymentId) throw new Exception("Ordre non lié"); return Task.FromResult(outcome); });
            foreach (int code in new[] { 3010, 1641 })
            {
                journal.Write(new ApplyRecord(order.DeploymentId, order.Version, order.Package.Sha256, "reboot_required", code));
                foreach (string failure in new[] { "reboot_required_same_boot", "reboot_profile_unverified", "reboot_installation_health_unverified", "reboot_code_version_unverified", "reboot_maintenance_unverified" })
                {
                    outcome = failure;
                    if (await Send() != failure || handler.Count != 0 || journal.Read()!.Phase != "reboot_required") throw new Exception("Résultat envoyé sans preuve : " + failure);
                }
            }
            journal.Write(new ApplyRecord(order.DeploymentId, order.Version, order.Package.Sha256, "launching", null));
            int prior = checks; outcome = "reboot_verified";
            if (await Send() != "handoff_pending_reconciliation" || checks != prior || handler.Count != 0) throw new Exception("Lancement ambigu promu");
            journal.Write(new ApplyRecord(order.DeploymentId, order.Version, order.Package.Sha256, "installer_returned", 1604));
            if (await Send() != "installer_suspended_manual_review" || handler.Count != 0) throw new Exception("Suspension MSI signalée comme échec ou succès");
            journal.Write(new ApplyRecord(order.DeploymentId, order.Version, order.Package.Sha256, "installer_returned", 3010));
            File.WriteAllText(Path.Combine(staging, "order.json"), "ordre altéré");
            try { await Send(); throw new Exception("Ordre altéré accepté"); } catch (InvalidDataException) { }
            if (checks != prior || handler.Count != 0) throw new Exception("Vérification après ordre altéré");
            File.WriteAllBytes(Path.Combine(staging, "order.json"), envelope);
            try
            {
                await UpdateResults.ReportLockedAsync(staging, replay, "client-1", new Uri("https://updates.example/"), key, http,
                    _ => { }, _ => { }, _ => InstallationHealth.Verified, CancellationToken.None, _ => false, true, null,
                    (_, _) => throw new InvalidDataException("Signature de code invalide"));
                throw new Exception("Signature invalide acceptée");
            }
            catch (InvalidDataException) { }
            if (journal.Read()!.Phase != "installer_returned" || handler.Count != 0) throw new Exception("Signature absente signalée installée");
            healthy = false;
            if (await Send() != "version_observed_health_unverified" || handler.Count != 0 || journal.Read()!.ExitCode != 3010) throw new Exception("Santé finale ignorée");
            healthy = true;
            if (await Send() != "result_unavailable" || journal.Read()!.ExitCode != 3010 || journal.Read()!.Phase != "healthy") throw new Exception("Reprise après reboot invalide");
            int beforeRetry = checks;
            if (await Send() != "result_acknowledged" || checks != beforeRetry + 1 || handler.Count != 2 || handler.Bodies[0] != handler.Bodies[1])
                throw new Exception("Reprise ou idempotence incorrecte");
        }
        finally { Directory.Delete(root, true); }
    }
    private sealed class Handler : HttpMessageHandler
    {
        internal int Count; internal List<string> Bodies = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        { Count++; Bodies.Add(await request.Content!.ReadAsStringAsync(token)); return new HttpResponseMessage(Count == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK); }
    }
    private sealed class Journal : IApplyJournal { public ApplyRecord? Value; public ApplyRecord? Read() => Value; public void Write(ApplyRecord record) => Value = record; }
    private sealed class Evidence : IApplyEvidence
    {
        public Task RevalidateAsync(ApplyRecord record, CancellationToken token) => Task.CompletedTask;
        public Task<bool> HealthyAsync(ApplyRecord record, CancellationToken token) => Task.FromResult(false);
    }
    private sealed class Installer(int code) : IMsiInstaller
    {
        public int Calls;
        public Task<int> InstallAsync(string path, CancellationToken token) { Calls++; return Task.FromResult(code); }
    }
}
