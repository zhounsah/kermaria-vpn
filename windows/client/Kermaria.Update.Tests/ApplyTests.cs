using Kermaria.Update;

internal static class ApplyTests
{
    internal static async Task RunAsync()
    {
        var directory = Path.Combine(Path.GetTempPath(), "kvp-apply-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var journal = new ApplyJournal(directory, _ => { }, _ => { }); // ACL checks are doubles.
            var request = new ApplyRecord(Guid.NewGuid().ToString("D"), "0.1.2", new string('A', 64), "prepared", null);
            string path = Path.Combine(directory, "package.msi");
            var evidence = new Evidence(); var installer = new Installer();
            evidence.FailAt = 1;
            await Reject(() => ApplyTransaction.ExecuteAsync(request, path, journal, evidence, installer, CancellationToken.None));
            if (journal.Read() is not null || installer.Calls != 0) throw new Exception("Refus préalable incorrect");
            evidence.FailAt = 2; evidence.Calls = 0;
            await Reject(() => ApplyTransaction.ExecuteAsync(request, path, journal, evidence, installer, CancellationToken.None));
            if (journal.Read()?.Phase != "launching" || installer.Calls != 0) throw new Exception("Revalidation finale incorrecte");
            await Reject(() => ApplyTransaction.ExecuteAsync(request, path, journal, evidence, installer, CancellationToken.None));
            File.Delete(Path.Combine(directory, "update-apply.v1.json")); // isolated test fixture only
            evidence.FailAt = 0; evidence.Calls = 0; installer.Code = 3010;
            var reboot = await ApplyTransaction.ExecuteAsync(request, path, journal, evidence, installer, CancellationToken.None);
            if (reboot.Phase != "reboot_required" || journal.Read() != reboot || installer.Calls != 1)
                throw new Exception("Reboot non conservé");
            await Reject(() => ApplyTransaction.ExecuteAsync(request, path, journal, evidence, installer, CancellationToken.None));
            File.Delete(Path.Combine(directory, "update-apply.v1.json"));
            installer.Code = 0; evidence.Health = false;
            var health = await ApplyTransaction.ExecuteAsync(request, path, journal, evidence, installer, CancellationToken.None);
            if (health.Phase != "health_unverified") throw new Exception("Santé non vérifiée acceptée");
            File.Delete(Path.Combine(directory, "update-apply.v1.json"));
            installer.Code = 1603;
            var failed = await ApplyTransaction.ExecuteAsync(request, path, journal, evidence, installer, CancellationToken.None);
            if (failed.Phase != "installer_failed" || failed.ExitCode != 1603) throw new Exception("Échec MSI perdu");
            File.Delete(Path.Combine(directory, "update-apply.v1.json"));
            installer.Crash = true;
            try { await ApplyTransaction.ExecuteAsync(request, path, journal, evidence, installer, CancellationToken.None); throw new Exception("Coupure attendue"); }
            catch (IOException) { }
            if (journal.Read()?.Phase != "launching") throw new Exception("Coupure ambiguë perdue");
            await Reject(() => ApplyTransaction.ExecuteAsync(request, path, journal, evidence, installer, CancellationToken.None));
            File.WriteAllText(Path.Combine(directory, "update-apply.v1.json"), "{}");
            try { _ = journal.Read(); throw new Exception("Journal corrompu accepté"); }
            catch (System.Text.Json.JsonException) { }
        }
        finally { Directory.Delete(directory, true); }
    }
    private static async Task Reject(Func<Task<ApplyRecord>> action)
    {
        try { await action(); throw new Exception("Transaction refusée attendue"); }
        catch (InvalidDataException) { }
    }
    private sealed class Evidence : IApplyEvidence
    {
        internal int Calls, FailAt; internal bool Health;
        public Task RevalidateAsync(ApplyRecord record, CancellationToken token)
        { if (++Calls == FailAt) throw new InvalidDataException("preuve indisponible"); return Task.CompletedTask; }
        public Task<bool> HealthyAsync(ApplyRecord record, CancellationToken token) => Task.FromResult(Health);
    }
    private sealed class Installer : IMsiInstaller
    {
        internal int Calls, Code; internal bool Crash;
        public Task<int> InstallAsync(string path, CancellationToken token)
        { Calls++; if (Crash) throw new IOException("coupure simulée"); return Task.FromResult(Code); }
    }
}
