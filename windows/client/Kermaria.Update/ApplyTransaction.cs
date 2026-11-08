using System.Diagnostics;

namespace Kermaria.Update;

// Internal building block only: no production caller can supply the required evidence yet.
internal sealed record ApplyRecord(string DeploymentId, string Version, string PackageSha256, string Phase, int? ExitCode);
internal interface IApplyJournal
{
    ApplyRecord? Read();
    void Write(ApplyRecord record);
}
internal interface IApplyEvidence
{
    // Implementations must revalidate signed authorization, revocation, identity, version,
    // exclusive VPN inactivity, and the locked file immediately before invoking MSI.
    Task RevalidateAsync(ApplyRecord record, CancellationToken token);
    Task<bool> HealthyAsync(ApplyRecord record, CancellationToken token);
}
internal interface IMsiInstaller
{
    Task<int> InstallAsync(string path, CancellationToken token);
}

internal static class ApplyTransaction
{
    internal static async Task<ApplyRecord> ExecuteAsync(ApplyRecord request, string path, IApplyJournal journal,
        IApplyEvidence evidence, IMsiInstaller installer, CancellationToken token, Action<ApplyRecord>? beforeInstaller = null)
    {
        if (!Guid.TryParseExact(request.DeploymentId, "D", out _) ||
            !ProductVersion.TryParse(request.Version, out _) || request.PackageSha256 is null || request.PackageSha256.Length != 64 ||
            !request.PackageSha256.All(Uri.IsHexDigit) || request.Phase != "prepared" || request.ExitCode is not null ||
            !Path.IsPathFullyQualified(path)) throw new InvalidDataException("Transaction invalide");
        var previous = journal.Read();
        // Any pre-existing record, including one left by a crash, requires explicit reconciliation.
        if (previous is not null) throw new InvalidDataException("Transaction existante ou résultat non acquitté");
        token.ThrowIfCancellationRequested();
        await evidence.RevalidateAsync(request, token);
        // Persist before starting MSI. A crash between this write and process creation is ambiguous.
        var launched = request with { Phase = "launching" };
        journal.Write(launched);
        await evidence.RevalidateAsync(request, token);
        beforeInstaller?.Invoke(launched);
        int code = await installer.InstallAsync(path, token);
        var completed = launched with { Phase = "installer_returned", ExitCode = code };
        journal.Write(completed);
        if (code == 3010 || code == 1641)
        {
            var reboot = completed with { Phase = "reboot_required" };
            journal.Write(reboot); return reboot;
        }
        // ERROR_INSTALL_SUSPEND means an incomplete suspended installation, not a terminal failure.
        if (code == 1604) return completed;
        if (code != 0)
        {
            var failed = completed with { Phase = "installer_failed" };
            journal.Write(failed); return failed;
        }
        var result = completed with { Phase = await evidence.HealthyAsync(completed, token) ? "healthy" : "health_unverified" };
        journal.Write(result); return result;
    }
}

// Mutex ownership is thread-affine; execute and release on this same thread.
internal static class ApplyMutex
{
    internal static T Run<T>(Func<Task<T>> operation)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var mutex = new Mutex(false, @"Global\KermariaVPN.Update.Apply.v1");
        bool owned = false;
        try
        {
            try { owned = mutex.WaitOne(0); }
            catch (AbandonedMutexException) { owned = true; throw new InvalidDataException("Verrou abandonné : réconciliation requise"); }
            if (!owned) throw new InvalidDataException("Mise à jour concurrente");
            return operation().GetAwaiter().GetResult();
        }
        finally { if (owned) mutex.ReleaseMutex(); }
    }
}

// Deliberately internal and not wired to the polling service. Callers must hold the
// protected file open without write/delete sharing through the whole installation.
internal sealed class WindowsMsiInstaller(string? logDirectory = null, Func<CancellationToken, Task<bool>>? qualification = null) : IMsiInstaller
{
    public async Task<int> InstallAsync(string path, CancellationToken token)
    {
        string? log = null;
        if (logDirectory is not null)
        {
            ProtectedDirectory.Check(logDirectory);
            log = Path.Combine(logDirectory, "msi-" + Guid.NewGuid().ToString("N") + ".log");
            using (var file = new FileStream(log, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) file.Flush(true);
            ProtectedDirectory.CheckFile(log);
        }
        bool qualifiedRestart = qualification is not null && await qualification(token);
        var start = CreateStartInfo(path, log, qualifiedRestart);
        using var process = Process.Start(start) ?? throw new IOException("Windows Installer indisponible");
        await process.WaitForExitAsync(token);
        return process.ExitCode;
    }
    internal static ProcessStartInfo CreateStartInfo(string path, string? log = null, bool qualifiedRestart = false)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
            throw new InvalidDataException("Chemin MSI invalide");
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var start = new ProcessStartInfo(Path.Combine(system, "msiexec.exe")) { UseShellExecute = false, CreateNoWindow = true };
        start.ArgumentList.Add("/i"); start.ArgumentList.Add(path); start.ArgumentList.Add("/qn");
        if (!qualifiedRestart) start.ArgumentList.Add("/norestart");
        if (log is not null)
        {
            if (!Path.IsPathFullyQualified(log) || log.StartsWith(@"\\", StringComparison.Ordinal)) throw new InvalidDataException("Chemin de journal invalide");
            start.ArgumentList.Add("/L*v"); start.ArgumentList.Add(log);
        }
        return start;
    }
}
