using System.ServiceProcess;
using System.Text.Json;
using Kermaria.Configuration;

// The rollback action runs after Windows Installer has restored the previous files.
internal static class UpgradeServiceStop
{
    private static readonly TimeSpan WaitLimit = TimeSpan.FromSeconds(30);
    private sealed record Journal(string Root, Guid Operation, bool EngineProvisioned, ExplicitServiceGuard.OwnedService[] Running);

    internal static void Stop(string root, Guid product)
    {
        var services = ExplicitServiceGuard.ForUpgrade(root);
        if (services.Any(service => service.State is not (1 or 4)))
            throw new InvalidOperationException("Wait for Kermaria server services to reach Running or Stopped before continuing.");

        string path = JournalPath(product);
        StorageSecurity.EnsurePrivateDirectory(Path.GetDirectoryName(path)!, machineOwned: true);
        var running = services.Where(service => service.State == 4).ToArray();
        using (var file = new FileInfo(path).Create(FileMode.CreateNew,
            System.Security.AccessControl.FileSystemRights.FullControl, FileShare.None, 4096,
            FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity()))
        {
            JsonSerializer.Serialize(file, new Journal(root, Guid.NewGuid(),
                services.Any(service => service.Name == ExplicitServiceGuard.Engine), running));
            file.Flush(true);
        }

        foreach (var entry in running)
        {
            using var service = OpenOwned(root, entry);
            if (service.Status == ServiceControllerStatus.Stopped) continue;
            if (service.Status != ServiceControllerStatus.Running)
                throw new InvalidOperationException($"Kermaria service {entry.Name} changed state during installation.");
            service.Stop(stopDependentServices: false);
            service.WaitForStatus(ServiceControllerStatus.Stopped, WaitLimit);
        }

        if (ExplicitServiceGuard.ForUpgrade(root).Any(service => service.State != 1))
            throw new InvalidOperationException("A Kermaria server service is still active.");
    }

    internal static void Restore(string root, Guid product)
    {
        string path = JournalPath(product);
        if (!File.Exists(path)) return;
        var journal = ReadJournal(path, root);
        if (File.Exists(BindingRollbackPath(product)))
            throw new InvalidOperationException("The engine binding rollback is unconfirmed. The installer will not restart the services.");
        var failures = new List<Exception>();
        foreach (var entry in journal.Running.Reverse())
        {
            try
            {
                using var service = OpenOwned(root, entry);
                if (service.Status == ServiceControllerStatus.Running) continue;
                if (service.Status == ServiceControllerStatus.StopPending)
                    service.WaitForStatus(ServiceControllerStatus.Stopped, WaitLimit);
                if (service.Status == ServiceControllerStatus.Stopped) service.Start();
                service.WaitForStatus(ServiceControllerStatus.Running, WaitLimit);
            }
            catch (Exception failure)
            {
                failures.Add(failure);
                Console.Error.WriteLine($"Could not restore Kermaria service {entry.Name}: {failure.Message}");
            }
        }
        if (failures.Count != 0) throw new AggregateException("Kermaria service rollback was incomplete.", failures);
        File.Delete(path);
    }

    internal static void Clear(string root, Guid product)
    {
        string path = JournalPath(product);
        if (!File.Exists(path)) return;
        _ = ReadJournal(path, root);
        File.Delete(path);
    }

    internal static (Guid Operation, bool EngineWasRunning)? EngineBindingOperation(string root, Guid product, bool allowMissing)
    {
        string path = JournalPath(product);
        if (allowMissing && !File.Exists(path)) return null;
        var journal = ReadJournal(path, root);
        return journal.EngineProvisioned ?
            (journal.Operation, journal.Running.Any(service => service.Name == ExplicitServiceGuard.Engine)) : null;
    }

    internal static void BeginBindingRollback(Guid product) =>
        WriteMaintenanceRecord(BindingRollbackPath(product), new { phase = "binding-rollback-started" });

    internal static void CompleteBindingRollback(Guid product) => File.Delete(BindingRollbackPath(product));

    internal static void RecordBindingDiagnostic(Guid product, Guid operation, string action, string code)
    {
        string directory = Path.GetDirectoryName(JournalPath(product))!;
        try
        {
            WriteMaintenanceRecord(Path.Combine(directory, $"{operation:N}-{action}.diagnostic.json"),
                new { operation, action, code, utc = DateTimeOffset.UtcNow });
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            Console.Error.WriteLine("Kermaria Server MSI: diagnostic storage unavailable.");
        }
    }

    private static void WriteMaintenanceRecord<T>(string path, T record)
    {
        using var file = new FileInfo(path).Create(FileMode.CreateNew,
            System.Security.AccessControl.FileSystemRights.FullControl, FileShare.None, 4096,
            FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity());
        JsonSerializer.Serialize(file, record);
        file.Flush(true);
    }

    private static string BindingRollbackPath(Guid product) => JournalPath(product) + ".binding-rollback";

    private static ServiceController OpenOwned(string root, ExplicitServiceGuard.OwnedService entry)
    {
        var observed = ExplicitServiceGuard.ForUpgrade(root).SingleOrDefault(service => service.Name == entry.Name);
        if (observed is null || observed.CommandSha256 != entry.CommandSha256)
            throw new InvalidOperationException($"Kermaria service {entry.Name} no longer belongs to this installation.");
        return new ServiceController(entry.Name);
    }

    private static Journal ReadJournal(string path, string root)
    {
        StorageSecurity.Verify(path, true);
        using var file = File.OpenRead(path);
        if (file.Length > 4096) throw new InvalidDataException("The server MSI rollback journal is too large.");
        var journal = JsonSerializer.Deserialize<Journal>(file);
        if (journal is null || journal.Operation == Guid.Empty || !ExplicitServiceGuard.SamePath(journal.Root, root))
            throw new InvalidDataException("The server MSI rollback journal describes another installation.");
        var names = new HashSet<string>(StringComparer.Ordinal);
        if (journal.Running is not { Length: <= 4 } ||
            journal.Running.Any(item => item is null || item.State != 4 || !names.Add(item.Name) ||
                item.CommandSha256 is not { Length: 64 } || !item.CommandSha256.All(char.IsAsciiHexDigit)))
            throw new InvalidDataException("Invalid server service rollback journal.");
        return journal;
    }

    private static string JournalPath(Guid product) =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Kermaria VPN Installer", product.ToString("N") + ".json");
}
