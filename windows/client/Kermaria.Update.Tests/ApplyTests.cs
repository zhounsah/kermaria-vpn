using Kermaria.Update;
using System.Security.Cryptography;

internal static class ApplyTests
{
    internal static async Task RunAsync()
    {
        foreach (string invalid in new[] { "0.1", "0.1.2.3", "256.1.1", "1.256.1", "1.1.65536", "01.2.3", "0.1.0-rc.2" })
            if (WindowsInstallerInventory.TryMsiVersion(invalid, out _)) throw new Exception("Version MSI ambiguë acceptée");
        if (!WindowsInstallerInventory.TryMsiVersion("0.1.2", out var v) || v != new Version(0, 1, 2)) throw new Exception("Version MSI valide refusée");
        if (OperatingSystem.IsWindows())
        {
            var pathWithSpaces = Path.Combine(Path.GetTempPath(), "paquet test.msi");
            var command = WindowsMsiInstaller.CreateStartInfo(pathWithSpaces);
            if (command.UseShellExecute || command.FileName != Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "msiexec.exe") ||
                !command.ArgumentList.SequenceEqual(new[] { "/i", pathWithSpaces, "/qn", "/norestart" })) throw new Exception("Invocation MSI invalide");
            string log = Path.Combine(Path.GetTempPath(), "update-test.log");
            var logged = WindowsMsiInstaller.CreateStartInfo(pathWithSpaces, log);
            if (!logged.ArgumentList.SequenceEqual(new[] { "/i", pathWithSpaces, "/qn", "/norestart", "/L*v", log })) throw new Exception("Journal MSI incorrect");
        }
        var installed = ("{11111111-1111-1111-1111-111111111111}", new Version(0, 1, 1));
        var candidate = ("{22222222-2222-2222-2222-222222222222}", new Version(0, 1, 2));
        WindowsInstallerInventory.RequireUpgrade("0.1.2", installed, candidate);
        void RejectUpgrade(string signed, (string, Version) before, (string, Version) after)
        {
            try { WindowsInstallerInventory.RequireUpgrade(signed, before, after); throw new Exception("Mise à niveau invalide acceptée"); }
            catch (InvalidDataException) { }
        }
        RejectUpgrade("0.1.3", installed, candidate);
        RejectUpgrade("0.1.2", candidate, candidate);
        RejectUpgrade("0.1.1", candidate, installed);
        RejectUpgrade("0.1.2", installed, (installed.Item1, candidate.Item2));
        var realMsi = Environment.GetEnvironmentVariable("KVPN_TEST_SIGNED_LAB_MSI");
        if (OperatingSystem.IsWindows() && realMsi is not null)
        {
            using var stream = new FileStream(realMsi, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!Convert.ToHexString(SHA256.HashData(stream)).Equals("1687CAF3A07D8B34FB5806B06F0FA91755F449E52C78F5A472970AD2725FDC85", StringComparison.Ordinal))
                throw new Exception("Empreinte MSI LAB inattendue");
            var actual = WindowsInstallerInventory.Package(realMsi);
            if (actual.Version != new Version(0, 1, 2)) throw new Exception("Version MSI LAB inattendue");
        }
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
